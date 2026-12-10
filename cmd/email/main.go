package main

import (
	"context"
	"fmt"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/blobseal"
	"github.com/nbd-wtf/go-nostr/nip19"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-common/platform"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/abuse"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/api"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/auth"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/blossom"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/config"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/domains"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/email"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/encryption"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/identity"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/logging"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/metrics"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/ratelimit"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/relays"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/storage"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/transport"
	"git.aegis-hq.xyz/coldforge/cloistr-email/internal/usage"
	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
)

func main() {
	// Load configuration first: it sets the log level.
	cfg, err := config.Load()
	level := "info"
	if cfg != nil {
		level = cfg.LogLevel
	}
	logger := logging.New(level, os.Stderr)
	defer func() { _ = logger.Sync() }()
	if err != nil {
		logger.Fatal("Failed to load configuration", zap.Error(err))
	}

	logger.Info("Starting coldforge-email service",
		zap.String("version", "0.1.0"),
		zap.String("listen_addr", cfg.ListenAddr),
		zap.String("metrics_addr", cfg.MetricsAddr),
	)

	// Initialize storage
	db, err := storage.NewPostgres(cfg.DatabaseURL, logger)
	if err != nil {
		logger.Fatal("Failed to initialize database", zap.Error(err))
	}
	defer func() { _ = db.Close() }()

	// Run migrations
	if err := db.Migrate(context.Background()); err != nil {
		logger.Fatal("Failed to run migrations", zap.Error(err))
	}

	// Initialize Redis for session management
	sessionStore, err := storage.NewRedisSessionStore(cfg.RedisURL, logger)
	if err != nil {
		logger.Fatal("Failed to initialize session store", zap.Error(err))
	}

	// Initialize NIP-46 auth handler
	authHandler, err := auth.NewNIP46Handler(
		cfg.NSECBunkerRelayURL,
		sessionStore,
		logger,
	)
	if err != nil {
		logger.Fatal("Failed to initialize auth handler", zap.Error(err))
	}
	// Unified-auth slice 3: fall back to signer session validation when Redis
	// misses. Both URLs are required by config.Load.
	authHandler.WithSignerURL(cfg.SignerURL)
	authHandler.WithAuthCookieName(cfg.AuthCookieName)
	logger.Info("Signer session fallback enabled", zap.String("signer_url", cfg.SignerURL))
	authHandler.WithEndedSessions(cfg.SignerInternalURL, cfg.SignerInternalAPISecret)
	logger.Info("Signer ended-sessions check", zap.Bool("enabled", cfg.SignerInternalURL != ""))
	// Option D: signer-as-bunker bootstrap relay.
	authHandler.WithNostrConnectRelay(cfg.NostrConnectRelay)
	logger.Info("NostrConnect relay configured", zap.String("relay", cfg.NostrConnectRelay))

	// Initialize relay preferences client (cloistr-common integration)
	relayClient, err := relays.NewClient(logger)
	if err != nil {
		logger.Fatal("Invalid relay preferences configuration", zap.Error(err))
	}

	// Initialize API handler
	apiHandler := api.NewHandler(
		db,
		authHandler,
		sessionStore,
		cfg,
		logger,
		api.WithRelayClient(relayClient),
	)

	// --- v2 email pipeline ---
	// Assemble the encrypted send/receive path: identity validation, NIP-44
	// encryption (server-side via the user's NIP-46 bunker), and SMTP transport
	// with optional DKIM signing.
	nip05Resolver := encryption.NewNIP05Resolver(logger)
	addressStore := storage.NewAddressStoreAdapter(db, identity.Domain, logger)
	identitySvc := identity.NewService(addressStore, nip05Resolver, logger)

	// Enable cloistr-me as the authoritative cross-check for sender address
	// ownership. Opt-in via CLOISTR_ME_SECRET: when unset, verification is
	// skipped (the client fails open) and ValidateSender trusts the local
	// addresses table only. When set, sends are verified against cloistr-me.
	if cfg.CloistrMeSecret != "" {
		identitySvc = identitySvc.WithVerifier(
			identity.NewCloistrMeClient(cfg.CloistrMeURL, cfg.CloistrMeSecret, logger),
		)
		logger.Info("cloistr-me sender address verification enabled",
			zap.String("cloistr_me_url", cfg.CloistrMeURL))
	} else {
		logger.Warn("CLOISTR_ME_SECRET not set — sender address ownership verification disabled (local addresses table only)")
	}

	// EmailEncryptor performs server-side NIP-44 using the user's bunker
	// (NIP46Handler satisfies encryption.Encryptor) and NIP-05 key resolution.
	emailEncryptor := encryption.NewEmailEncryptor(authHandler, nip05Resolver, logger)

	smtpOutConfig := &transport.SMTPConfig{
		Host:         cfg.SMTPHost,
		Port:         cfg.SMTPPort,
		Username:     cfg.SMTPUsername,
		Password:     cfg.SMTPPassword,
		UseTLS:       true,
		DeliveryMode: transport.DeliveryMode(cfg.SMTPDeliveryMode),
		LocalDomains: cfg.SMTPLocalDomains,
		// Outbound HELO/EHLO hostname must be a real FQDN matching our PTR
		// (mail.cloistr.xyz), not the default "localhost" which receivers
		// penalize/reject. SMTPInboundDomain is that hostname.
		LocalName: cfg.SMTPInboundDomain,
	}
	if cfg.DKIMDomain != "" && cfg.DKIMPrivateKey != "" {
		smtpOutConfig.DKIM = &transport.DKIMConfig{
			Domain:     cfg.DKIMDomain,
			Selector:   cfg.DKIMSelector,
			PrivateKey: cfg.DKIMPrivateKey,
		}
	}
	smtpTransport, err := transport.NewSMTPTransport(smtpOutConfig, emailEncryptor, logger)
	if err != nil {
		logger.Fatal("Failed to initialize SMTP transport", zap.Error(err))
	}

	transportMgr := transport.NewManager(logger)
	transportMgr.RegisterTransport(smtpTransport)

	// Multi-domain / BYO: served domains and their per-domain DKIM keys are held
	// in a live registry that re-reads the DB on demand. Outbound is signed with
	// the From: domain's key; inbound + internal/external classification use the
	// served-domains set. Reloads fan out across replicas via Dragonfly pub/sub,
	// so domain changes take effect without rolling pods.
	domainRegistry := domains.NewRegistry(db, sessionStore.GetClient(), logger)
	if err := domainRegistry.Reload(context.Background()); err != nil {
		logger.Warn("Failed to load served domains; using config defaults", zap.Error(err))
	}
	smtpTransport.WithDKIMProvider(domainRegistry)
	// Cancellable context so the pub/sub subscriber can be torn down on
	// shutdown instead of leaking (context.Background().Done() never fires).
	subscriberCtx, stopSubscriber := context.WithCancel(context.Background())
	defer stopSubscriber()
	go domainRegistry.StartSubscriber(subscriberCtx)

	// Server-side decryption on read uses a NIP-46-backed signer store.
	signerStore := auth.NewNIP46SignerStore(authHandler)
	encryptionSvc := encryption.NewEncryptionService(signerStore, logger)

	// Key discovery for the compose page goes through the same resolver the
	// send path checks client-mode keys against.
	apiHandler.SetRecipientResolver(identitySvc)
	apiHandler.SetDiscoverLimiter(ratelimit.NewDiscoverLimiter(
		ratelimit.NewRedisStore(sessionStore.GetClient()),
		ratelimit.DiscoverPerMinute, ratelimit.DiscoverPerHour, ratelimit.DiscoverPerDay,
	))

	emailSvc := email.NewService(identitySvc, transportMgr, encryptionSvc, db, logger)
	// Declared out here because the inbound processor needs the same servers to
	// store attachments arriving over SMTP; it was previously scoped to this
	// block, which is part of why inbound attachments had nowhere to go.
	var blossomServers []blossom.Server
	if len(cfg.BlossomServers) > 0 {
		blossomServers = make([]blossom.Server, len(cfg.BlossomServers))
		for i, url := range cfg.BlossomServers {
			blossomServers[i] = blossom.Server{URL: url, Priority: i}
		}
		emailSvc.WithBlossom(blossomServers, cfg.BlossomRedundancy)
		logger.Info("Blossom attachment offload enabled",
			zap.Int("servers", len(blossomServers)),
			zap.Int("redundancy", cfg.BlossomRedundancy))
	}
	// Attachments the server can read go to Blossom only sealed, under Mail's
	// service key. Without both secrets they are not stored there at all.
	var attachmentSealer *blobseal.Sealer
	var blossomServiceAuth blossom.AuthSigner
	if len(blossomServers) > 0 {
		sealer, auth, err := newAttachmentSealing(cfg)
		if err != nil {
			logger.Warn("Attachment sealing not configured; attachments the server can read will NOT be stored on Blossom", zap.Error(err))
		} else {
			attachmentSealer, blossomServiceAuth = sealer, auth
			emailSvc.WithAttachmentSealing(sealer, auth)
			logger.Info("Attachment sealing enabled", zap.String("service_pubkey", auth.PublicKey()))
		}
	}
	// Outbound abuse controls (audit C): tier send-rights (anonymous =
	// receive-only), per-account send state, and pubkey-keyed rate limits shared
	// across replicas via Dragonfly. In standalone mode platform.GetTier returns
	// "named", so self-hosters keep full send rights by default.
	platformClient, perr := newPlatformClient(cfg)
	if perr != nil {
		logger.Warn("Platform client unavailable; outbound abuse controls DISABLED", zap.Error(perr))
	}

	// Ladder marks live in Dragonfly so a throttle applied by one replica is
	// honoured by all of them. Constructed unconditionally — the send gate reads
	// it, and the detector below writes it.
	abuseMarks := abuse.NewRedisMarkStore(sessionStore.GetClient())

	if perr == nil {
		defer func() { _ = platformClient.Close() }()
		gate := email.NewSendGate(
			platformClient,
			db,
			ratelimit.NewRedisStore(sessionStore.GetClient()),
			ratelimit.DefaultLimits(),
		).WithThrottles(abuseMarks)
		emailSvc.WithSendGate(gate)
		logger.Info("Outbound abuse controls enabled",
			zap.String("platform_mode", cfg.PlatformMode))
	}

	// Bounce handling: also previously dead code. Bounces are the primary abuse
	// signal — a sender blasting invalid addresses shows up here first — but
	// nothing recorded them, so email_bounces stayed empty. Every bounce is
	// attributed back to the sending account so the ladder can compute a
	// per-account bounce rate rather than a service-wide one.
	bounceHandler := transport.NewBounceHandler(db.DB(), logger)

	// Feedback-loop ingestion. Complaint rate is a stronger signal than bounce
	// rate — a bounce means the address was wrong, a complaint means a real
	// person did not want the mail — but it stays empty until the sending
	// domains are enrolled in each provider's FBL programme.
	fblHandler := transport.NewFBLHandler(db.DB(), logger)

	// Outbound queue: durable store-and-forward for retries and the abuse
	// ladder's throttle/hold rungs. Previously dead code — constructed here and
	// drained by a worker so held messages are retained (not bounced) and
	// released when a hold lifts.
	outboundQueue := transport.NewOutboundQueue(db.DB(), transport.DefaultQueueConfig(), logger,
		transport.WithPermanentFailureCallback(
			func(ctx context.Context, m *transport.QueuedMessage, err error) {
				// The queue row knows exactly who sent this, so no attribution
				// guesswork is needed on this path.
				if recErr := bounceHandler.RecordOutboundFailure(ctx, m.MessageID,
					m.Metadata[transport.MetadataSenderPubkey], m.To, err); recErr != nil {
					logger.Error("Failed to record outbound failure as bounce",
						zap.String("message_id", m.MessageID), zap.Error(recErr))
				}
			}))
	emailSvc.WithQueue(outboundQueue)
	go outboundQueue.StartWorker(subscriberCtx, 30*time.Second, 20,
		func(ctx context.Context, m *transport.QueuedMessage) error {
			return smtpTransport.SendRaw(ctx, m.From, m.To, m.RawMessage)
		})

	// Detection ladder: the send gate answers "may this account send now?" from
	// tier and rate limits, which cannot see the patterns that only emerge across
	// many sends. This scanner watches bounce rate and burst velocity per account
	// and escalates warn → throttle → hold. The top rung stays off unless the
	// operator opts in, because a suspend revokes access to every Cloistr
	// service, not just email.
	if cfg.AbuseDetectionEnabled && cfg.AbuseScanInterval > 0 {
		abuseCfg := abuse.DefaultConfig()
		abuseCfg.Thresholds.AllowAutoSuspend = cfg.AbuseAutoSuspend

		ladder := abuse.NewLadder(abuseCfg, abuseMarks, db, outboundQueue, logger)
		detector := abuse.NewDetector(abuse.NewPostgresSignals(db.DB()), ladder, abuseCfg, logger)
		go detector.Run(subscriberCtx, cfg.AbuseScanInterval)
	} else {
		logger.Warn("Abuse detection ladder DISABLED; rate limits and tier gating still apply")
	}

	// Storage quota reconciliation. Email is one component of a platform-wide
	// storage pool, and incremental reporting drifts as messages are deleted, so
	// this periodically re-measures what each mailbox actually holds and
	// corrects the recorded figure.
	//
	// Platform mode only: in standalone there is no shared quota pool to be a
	// component of — RecordUsage tracks in memory — so reconciling against a
	// user_quota_usage table that a self-hoster does not have is incoherent.
	switch {
	case perr != nil:
		// No platform client; nothing to report usage to.
	case platformClient.Mode() != platform.ModePlatform:
		logger.Info("Storage usage reconciler not started (standalone mode has no shared quota pool)")
	case cfg.UsageReconcileInterval <= 0:
		logger.Warn("Storage usage reconciler DISABLED; quota figures will drift as mail is deleted")
	default:
		reconciler := usage.New(db.DB(), platformClient, logger)
		go reconciler.Run(subscriberCtx, cfg.UsageReconcileInterval)
	}

	emailHandler := api.NewEmailHandler(emailSvc, logger)

	// Setup routes. Extracted into buildRouter so the route table can be
	// exercised directly by tests (httptest against the real *mux.Router)
	// without needing a live DB/Redis connection — route registration itself
	// never touches either.
	router := buildRouter(db, domainRegistry, apiHandler, emailHandler, cfg, logger)

	// Start API server
	apiServer := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Start metrics server
	metricsRouter := mux.NewRouter()
	metricsRouter.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).Methods("GET")
	metricsRouter.Handle("/metrics", promhttp.Handler())

	metricsServer := &http.Server{
		Addr:    cfg.MetricsAddr,
		Handler: metricsRouter,
	}

	// Initialize inbound SMTP server if enabled
	var smtpServer *transport.SMTPServer
	if cfg.SMTPInboundEnabled {
		// Reuse the NIP-05 resolver constructed for the v2 pipeline.
		inboundProcessor := email.NewInboundProcessor(db, nip05Resolver, logger)

		// Store attachments that arrive over SMTP. Returns nil when Blossom is
		// unconfigured, in which case the processor records attachment metadata
		// so the recipient still SEES that a file was sent.
		if up := email.NewBlossomAttachmentUploader(blossomServiceAuth, attachmentSealer, blossomServers, cfg.BlossomRedundancy, logger); up != nil {
			inboundProcessor.SetAttachmentUploader(up)
			logger.Info("Inbound attachment storage enabled",
				zap.Int("servers", len(blossomServers)))
		} else {
			logger.Warn("Inbound attachments will be recorded without content (Blossom servers or attachment sealing not configured)")
		}

		// Create SMTP server config
		smtpConfig := &transport.SMTPServerConfig{
			ListenAddr:     cfg.SMTPInboundAddr,
			Domain:         cfg.SMTPInboundDomain,
			AllowedDomains: cfg.SMTPInboundDomains,
			TLSCertFile:    cfg.SMTPInboundTLSCert,
			TLSKeyFile:     cfg.SMTPInboundTLSKey,
		}

		// Create SMTP server. The bounce handler intercepts DSNs before they are
		// delivered as ordinary mail, so returned messages become abuse signal
		// instead of inbox noise.
		smtpServer = transport.NewSMTPServer(smtpConfig, inboundProcessor, inboundProcessor, logger,
			transport.WithBounceHandler(bounceHandler),
			transport.WithFBLHandler(fblHandler))
	}

	// Start servers in goroutines
	go func() {
		logger.Info("Starting API server", zap.String("addr", cfg.ListenAddr))
		if err := apiServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatal("API server error", zap.Error(err))
		}
	}()

	go func() {
		logger.Info("Starting metrics server", zap.String("addr", cfg.MetricsAddr))
		if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatal("Metrics server error", zap.Error(err))
		}
	}()

	// Start SMTP server if enabled
	if smtpServer != nil {
		go func() {
			logger.Info("Starting inbound SMTP server", zap.String("addr", cfg.SMTPInboundAddr))
			if err := smtpServer.Start(); err != nil {
				logger.Error("SMTP server error", zap.Error(err))
			}
		}()
	}

	// Graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	logger.Info("Shutting down...")

	// Stop the domain-reload subscriber before tearing down the servers.
	stopSubscriber()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := apiServer.Shutdown(ctx); err != nil {
		logger.Error("API server shutdown error", zap.Error(err))
	}

	if err := metricsServer.Shutdown(ctx); err != nil {
		logger.Error("Metrics server shutdown error", zap.Error(err))
	}

	if smtpServer != nil {
		if err := smtpServer.Stop(); err != nil {
			logger.Error("SMTP server shutdown error", zap.Error(err))
		}
	}

	logger.Info("Shutdown complete")
}

// buildRouter constructs the full HTTP route table for the API server.
// Extracted out of main() so tests can exercise the real route table with
// httptest, independent of any live DB/Redis connection — registering routes
// never calls into db or domainRegistry, it only closes over them for the
// handlers that need them at request time.
func buildRouter(
	db *storage.PostgreSQL,
	domainRegistry *domains.Registry,
	apiHandler *api.Handler,
	emailHandler *api.EmailHandler,
	cfg *config.Config,
	logger *zap.Logger,
) *mux.Router {
	router := mux.NewRouter()

	// Health check
	router.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"status":"ok","service":"coldforge-email","timestamp":"%s"}`, time.Now().UTC().Format(time.RFC3339))
	}).Methods("GET")

	// Ready check
	router.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		if err := db.Ping(context.Background()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprintf(w, `{"status":"not_ready","reason":"database"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"status":"ready"}`)
	}).Methods("GET")

	// API v1 routes
	v1 := router.PathPrefix("/api/v1").Subrouter()

	// Authentication endpoints
	authRoutes := v1.PathPrefix("/auth").Subrouter()
	authRoutes.HandleFunc("/nip46/challenge", apiHandler.StartNIP46Auth).Methods("POST")
	authRoutes.HandleFunc("/nip46/verify", apiHandler.VerifyNIP46Auth).Methods("POST")
	authRoutes.Handle("/logout", apiHandler.AuthMiddleware(http.HandlerFunc(apiHandler.Logout))).Methods("POST")

	// RFC-004: client-side signing endpoints (backend verifies only; no server-side key).
	authRoutes.HandleFunc("/challenge", apiHandler.StartChallenge).Methods("GET")
	authRoutes.HandleFunc("/verify", apiHandler.VerifyChallenge).Methods("POST")
	authRoutes.HandleFunc("/refresh", apiHandler.RefreshToken).Methods("POST")
	authRoutes.HandleFunc("/token-info", apiHandler.TokenInfo).Methods("GET")

	// No v1 email routes: list/read/reply/delete were stubs that answered
	// success without doing anything. Mail is /api/v2/email/*; a reply is a
	// send with in_reply_to.

	// Keys & discovery endpoints
	keyRoutes := v1.PathPrefix("/keys").Subrouter()
	keyRoutes.Use(apiHandler.AuthMiddleware)
	keyRoutes.HandleFunc("/discover", apiHandler.DiscoverKey).Methods("GET")
	// No /keys/import: it was a stub that answered "imported" and saved nothing.
	keyRoutes.HandleFunc("/mine", apiHandler.GetMyKey).Methods("GET")

	// Contacts endpoints
	contactRoutes := v1.PathPrefix("/contacts").Subrouter()
	contactRoutes.Use(apiHandler.AuthMiddleware)
	contactRoutes.HandleFunc("", apiHandler.ListContacts).Methods("GET")
	contactRoutes.HandleFunc("", apiHandler.AddContact).Methods("POST")
	contactRoutes.HandleFunc("/{id}", apiHandler.GetContact).Methods("GET")
	contactRoutes.HandleFunc("/{id}", apiHandler.UpdateContact).Methods("PUT")
	contactRoutes.HandleFunc("/{id}", apiHandler.DeleteContact).Methods("DELETE")

	// Encryption preference endpoints.
	//
	// The Settings screen posted to /api/v1/encryption/preferred-mode against a
	// route that did not exist, so every save 404'd silently and the preference
	// never applied.
	encRoutes := v1.PathPrefix("/encryption").Subrouter()
	encRoutes.Use(apiHandler.AuthMiddleware)
	encRoutes.HandleFunc("/preferred-mode", apiHandler.GetEncryptionPreference).Methods("GET")
	encRoutes.HandleFunc("/preferred-mode", apiHandler.SetEncryptionPreference).Methods("POST")
	// The Settings page has always requested this on load; the route never
	// existed, so it 404'd on every page load (MAIL-7/36/37/38).
	encRoutes.HandleFunc("/capabilities", apiHandler.GetEncryptionCapabilities).Methods("GET")

	// Relay preferences endpoint (cloistr-common integration)
	relayRoutes := v1.PathPrefix("/relays").Subrouter()
	relayRoutes.HandleFunc("/prefs", apiHandler.GetRelayPrefs).Methods("GET")

	// API v2 routes — encrypted email pipeline
	v2 := router.PathPrefix("/api/v2").Subrouter()
	emailV2Routes := v2.PathPrefix("/email").Subrouter()
	emailV2Routes.Use(apiHandler.AuthMiddleware)
	emailV2Routes.HandleFunc("/send", emailHandler.SendEmailV2).Methods("POST")
	emailV2Routes.HandleFunc("/bulk", emailHandler.BulkActionV2).Methods("POST")
	emailV2Routes.HandleFunc("/drafts", emailHandler.CreateDraftV2).Methods("POST")
	emailV2Routes.HandleFunc("/drafts/{id}", emailHandler.UpdateDraftV2).Methods("PUT")
	emailV2Routes.HandleFunc("", emailHandler.ListEmailsV2).Methods("GET")
	// Before /{id}, or mux would treat "stats" as an email id.
	emailV2Routes.HandleFunc("/stats", emailHandler.EmailStatsV2).Methods("GET")
	emailV2Routes.HandleFunc("/{id}", emailHandler.GetEmailV2).Methods("GET")
	emailV2Routes.HandleFunc("/{id}", emailHandler.DeleteEmailV2).Methods("DELETE")
	emailV2Routes.HandleFunc("/{id}/archive", emailHandler.ArchiveEmailV2).Methods("PATCH")
	emailV2Routes.HandleFunc("/{id}/read", emailHandler.MarkReadV2).Methods("PATCH")
	emailV2Routes.HandleFunc("/{id}/unread", emailHandler.MarkUnreadV2).Methods("PATCH")
	emailV2Routes.HandleFunc("/{id}/star", emailHandler.ToggleStarV2).Methods("PATCH")
	emailV2Routes.HandleFunc("/{id}/move", emailHandler.MoveEmailV2).Methods("PATCH")
	emailV2Routes.HandleFunc("/{id}/labels", emailHandler.AddLabelV2).Methods("POST")
	emailV2Routes.HandleFunc("/{id}/labels", emailHandler.RemoveLabelV2).Methods("DELETE")
	emailV2Routes.HandleFunc("/{id}/attachments/{attachmentId}", emailHandler.GetAttachmentV2).Methods("GET")

	// API v2 auth routes — Option D signer-as-bunker bootstrap + NIP-46 status
	authV2Routes := v2.PathPrefix("/auth").Subrouter()
	authV2Routes.Use(apiHandler.AuthMiddleware)
	authV2Routes.HandleFunc("/nostrconnect/init", apiHandler.InitNostrConnect).Methods("POST")
	authV2Routes.HandleFunc("/nip46/status", apiHandler.NIP46Status).Methods("GET")

	// Internal domain-admin API — served-domain + per-domain DKIM management,
	// consumed by the admin page (cloistr-me). Guarded by INTERNAL_API_SECRET;
	// only registered when the secret is configured. Private keys never leave
	// this service (responses carry only the public DKIM record).
	if cfg.InternalAPISecret != "" {
		domainAdmin := api.NewInternalDomainHandler(db, domainRegistry, domains.NewNetDNSChecker(), cfg.InternalAPISecret, logger)
		internalRoutes := router.PathPrefix("/internal/v1/domains").Subrouter()
		internalRoutes.Use(domainAdmin.AuthMiddleware)
		internalRoutes.HandleFunc("", domainAdmin.ListDomains).Methods("GET")
		internalRoutes.HandleFunc("", domainAdmin.CreateDomain).Methods("POST")
		internalRoutes.HandleFunc("/{domain}", domainAdmin.DeleteDomain).Methods("DELETE")
		internalRoutes.HandleFunc("/{domain}/verify", domainAdmin.VerifyDomain).Methods("POST")
		internalRoutes.HandleFunc("/{domain}/activate", domainAdmin.ActivateDomain).Methods("POST")
		internalRoutes.HandleFunc("/{domain}/deactivate", domainAdmin.DeactivateDomain).Methods("POST")
		internalRoutes.HandleFunc("/{domain}/rotate-dkim", domainAdmin.RotateDKIM).Methods("POST")
		logger.Info("Internal domain-admin API enabled at /internal/v1/domains")
	} else {
		logger.Warn("INTERNAL_API_SECRET not set — domain-admin API disabled")
	}

	// Middleware
	router.Use(loggingMiddleware(logger))
	router.Use(corsMiddleware())

	return router
}

// loggingMiddleware logs HTTP requests and records metrics
func loggingMiddleware(logger *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			// Create a response writer wrapper to capture status code
			wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

			next.ServeHTTP(wrapped, r)

			duration := time.Since(start)

			// Log the request
			logger.Info("HTTP request",
				zap.String("method", r.Method),
				zap.String("path", r.URL.Path), // not the query: it can hold searches and addresses
				zap.Int("status", wrapped.statusCode),
				zap.Duration("duration", duration),
				zap.String("remote_addr", r.RemoteAddr),
			)

			// Record metrics
			// Normalize path to avoid high cardinality (remove IDs)
			path := normalizePath(r.URL.Path)
			metrics.HTTPRequestsTotal.WithLabelValues(
				r.Method,
				path,
				strconv.Itoa(wrapped.statusCode),
			).Inc()
			metrics.HTTPRequestDuration.WithLabelValues(r.Method, path).Observe(duration.Seconds())
		})
	}
}

// normalizePath normalizes URL paths to avoid high cardinality metrics
// by replacing dynamic segments like UUIDs and IDs with placeholders
func normalizePath(path string) string {
	// Common patterns to normalize
	// /api/v1/emails/123e4567-e89b-12d3-a456-426614174000 -> /api/v1/emails/:id
	// /api/v1/contacts/abc123 -> /api/v1/contacts/:id
	segments := make([]string, 0)
	for _, seg := range splitPath(path) {
		if isIDSegment(seg) {
			segments = append(segments, ":id")
		} else {
			segments = append(segments, seg)
		}
	}
	if len(segments) == 0 {
		return "/"
	}
	return "/" + joinPath(segments)
}

func splitPath(path string) []string {
	result := make([]string, 0)
	for _, seg := range splitString(path, '/') {
		if seg != "" {
			result = append(result, seg)
		}
	}
	return result
}

func splitString(s string, sep rune) []string {
	var result []string
	current := ""
	for _, c := range s {
		if c == sep {
			if current != "" {
				result = append(result, current)
				current = ""
			}
		} else {
			current += string(c)
		}
	}
	if current != "" {
		result = append(result, current)
	}
	return result
}

func joinPath(segments []string) string {
	result := ""
	for i, seg := range segments {
		if i > 0 {
			result += "/"
		}
		result += seg
	}
	return result
}

func isIDSegment(seg string) bool {
	// UUID pattern (8-4-4-4-12 hex chars)
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' && seg[18] == '-' && seg[23] == '-' {
		return true
	}
	// Numeric ID
	if len(seg) > 0 && len(seg) < 20 {
		allDigits := true
		for _, c := range seg {
			if c < '0' || c > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	// Hex string (common for various IDs)
	if len(seg) >= 16 && len(seg) <= 64 {
		allHex := true
		for _, c := range seg {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				allHex = false
				break
			}
		}
		if allHex {
			return true
		}
	}
	return false
}

// corsMiddleware adds CORS headers
func corsMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusOK)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// responseWriter wraps http.ResponseWriter to capture status code
type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

// newPlatformClient builds the shared platform client. Its errors can repeat
// the database DSN (driver parse and connect errors), and the caller logs
// them, so the password is scrubbed here.
func newPlatformClient(cfg *config.Config) (*platform.Client, error) {
	c, err := platform.NewClient(platform.Config{
		Mode:        platform.Mode(cfg.PlatformMode),
		DatabaseURL: cfg.DatabaseURL,
		ServiceID:   "email",
	})
	return c, storage.RedactDSNError(err, cfg.DatabaseURL)
}

// newAttachmentSealing builds the attachment sealer and Mail's Blossom signing
// key from config. Errors never include key material: a parse error could
// quote part of the key, so they are replaced with fixed text.
func newAttachmentSealing(cfg *config.Config) (*blobseal.Sealer, blossom.AuthSigner, error) {
	if cfg.AttachmentKEK == "" || cfg.BlossomSigningKey == "" {
		return nil, nil, fmt.Errorf("ATTACHMENT_KEK and MAIL_BLOSSOM_SIGNING_KEY must both be set")
	}
	sealer, err := blobseal.NewSealer(cfg.AttachmentKEK)
	if err != nil {
		return nil, nil, fmt.Errorf("ATTACHMENT_KEK is invalid (must be base64 of 32 random bytes)")
	}
	key := strings.TrimSpace(cfg.BlossomSigningKey)
	if strings.HasPrefix(key, "nsec") {
		prefix, v, derr := nip19.Decode(key)
		hexKey, ok := v.(string)
		if derr != nil || prefix != "nsec" || !ok {
			return nil, nil, fmt.Errorf("MAIL_BLOSSOM_SIGNING_KEY is invalid (want 64 hex chars or nsec)")
		}
		key = hexKey
	}
	auth, err := blossom.NewLocalAuthSigner(key)
	if err != nil {
		return nil, nil, fmt.Errorf("MAIL_BLOSSOM_SIGNING_KEY is invalid (want 64 hex chars or nsec)")
	}
	return sealer, auth, nil
}

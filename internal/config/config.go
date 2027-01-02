package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"git.aegis-hq.xyz/coldforge/cloistr-common/sessionsended"
	"github.com/joho/godotenv"
)

// Config holds all configuration for the service
type Config struct {
	// Server
	ListenAddr  string
	MetricsAddr string

	// Database
	DatabaseURL string

	// Cache
	RedisURL string

	// SMTP Outbound (for email delivery)
	SMTPHost         string
	SMTPPort         int
	SMTPUsername     string
	SMTPPassword     string
	SMTPDeliveryMode string // "relay", "direct", or "hybrid"
	SMTPLocalDomains []string

	// SMTP Inbound (for receiving email)
	SMTPInboundEnabled bool
	SMTPInboundAddr    string   // Address to listen on (e.g., ":25")
	SMTPInboundDomain  string   // Server hostname for HELO
	SMTPInboundDomains []string // Domains we accept mail for
	SMTPInboundTLSCert string   // Path to TLS cert (optional)
	SMTPInboundTLSKey  string   // Path to TLS key (optional)

	// DKIM signing configuration
	DKIMDomain     string
	DKIMSelector   string
	DKIMPrivateKey string

	// Blossom storage (attachment offload). Empty BlossomServers disables it.
	BlossomServers    []string
	BlossomRedundancy int

	// Attachment sealing (internal/blobseal). AttachmentKEK is a base64 32-byte
	// key that wraps each blob's random key; BlossomSigningKey is Mail's own
	// Nostr key (hex or nsec) that signs Blossom uploads for attachments the
	// server stores. Both are secrets and must never be logged.
	AttachmentKEK     string
	BlossomSigningKey string

	IdentityServiceURL string

	// cloistr-me integration (address verification)
	CloistrMeURL    string // Base URL for cloistr-me internal API
	CloistrMeSecret string // Shared secret for internal API auth

	// PlatformMode selects cloistr-common platform integration:
	// "platform" (query get_user_tier / shared quotas) or "standalone"
	// (self-hosted: everyone is treated as a named tier). Abuse-control rate
	// limits apply in both modes; tier gating only bites in platform mode.
	PlatformMode string

	// Abuse detection ladder (warn → throttle → hold → suspend).
	//
	// AbuseDetectionEnabled gates the whole scanner. AbuseScanInterval is how
	// often active senders are re-evaluated.
	AbuseDetectionEnabled bool
	AbuseScanInterval     time.Duration

	// AbuseAutoSuspend permits the ladder's top rung. Off by default and
	// deliberately so: a suspend sets users.enabled = FALSE, which revokes the
	// account's access to EVERY Cloistr service, not just email. Enable this
	// only once the thresholds have been calibrated against real traffic.
	AbuseAutoSuspend bool

	// AbuseEnforce lets the ladder act. Off by default: it then only reports
	// what it would do. It had never seen a real send before migration 018, so
	// its thresholds are untested.
	//
	// Do NOT turn it on before bounces are checked. Every recipient knows a
	// message's Message-ID, so anybody who got one can forge a bounce that counts
	// against its honest sender. A bounce must first be tied to the server we
	// delivered to, or to a signed return address, or must not weigh alone.
	AbuseEnforce bool

	// UsageReconcileInterval is how often this service re-measures each
	// mailbox's stored bytes and corrects its component of the shared platform
	// storage quota. Zero disables reconciliation.
	UsageReconcileInterval time.Duration

	// InternalAPISecret is the shared bearer secret for cloistr-email's OWN
	// internal API (e.g. the domain-admin endpoints the admin page calls).
	// Empty disables the internal API entirely.
	InternalAPISecret string

	// Unified-auth: Cloistr signer session validation (slice 3 — auth only).
	// Required (MAIL_SIGNER_URL): there is no built-in production address.
	SignerURL string

	// SignerInternalURL is where the signer says whose sign-ins it has ended, or
	// "none"; SignerInternalSecret is Mail's own secret for asking.
	SignerInternalURL    string
	SignerInternalSecret string

	// Logging
	LogLevel string

	// Environment
	Environment string
}

// Load loads configuration from environment variables
func Load() (*Config, error) {
	// Load .env file if it exists (for local development)
	_ = godotenv.Load()

	return &Config{
		// Server
		ListenAddr:  getEnv("LISTEN_ADDR", "0.0.0.0:8080"),
		MetricsAddr: getEnv("METRICS_ADDR", "0.0.0.0:9090"),

		// Database
		DatabaseURL: getEnvRequired("DATABASE_URL"),

		// Cache
		RedisURL: getEnvRequired("REDIS_URL"),

		// SMTP Outbound (for email delivery)
		SMTPHost:         getEnv("SMTP_HOST", "localhost"),
		SMTPPort:         getEnvInt("SMTP_PORT", 587),
		SMTPUsername:     getEnv("SMTP_USERNAME", ""),
		SMTPPassword:     getEnv("SMTP_PASSWORD", ""),
		SMTPDeliveryMode: getEnv("SMTP_DELIVERY_MODE", "relay"),
		SMTPLocalDomains: getEnvList("SMTP_LOCAL_DOMAINS", []string{}),

		// SMTP Inbound (for receiving email)
		SMTPInboundEnabled: getEnvBool("SMTP_INBOUND_ENABLED", false),
		SMTPInboundAddr:    getEnv("SMTP_INBOUND_ADDR", ":25"),
		SMTPInboundDomain:  getEnv("SMTP_INBOUND_DOMAIN", "localhost"),
		SMTPInboundDomains: getEnvList("SMTP_INBOUND_DOMAINS", []string{}),
		SMTPInboundTLSCert: getEnv("SMTP_INBOUND_TLS_CERT", ""),
		SMTPInboundTLSKey:  getEnv("SMTP_INBOUND_TLS_KEY", ""),

		// DKIM (optional - for signing outbound email)
		DKIMDomain:     getEnv("DKIM_DOMAIN", ""),
		DKIMSelector:   getEnv("DKIM_SELECTOR", "mail"),
		DKIMPrivateKey: getEnv("DKIM_PRIVATE_KEY", ""),

		// Blossom (optional - for attachment offload)
		BlossomServers:    getEnvList("BLOSSOM_SERVERS", []string{}),
		BlossomRedundancy: getEnvInt("BLOSSOM_REDUNDANCY", 2),
		AttachmentKEK:     getEnv("ATTACHMENT_KEK", ""),
		BlossomSigningKey: getEnv("MAIL_BLOSSOM_SIGNING_KEY", ""),

		IdentityServiceURL: getEnv("IDENTITY_SERVICE_URL", "http://localhost:3000"),

		// cloistr-me integration (address verification)
		CloistrMeURL:      getEnvRequired("CLOISTR_ME_URL"),
		CloistrMeSecret:   getEnv("CLOISTR_ME_SECRET", ""),
		PlatformMode:      getEnv("CLOISTR_MODE", "standalone"),
		InternalAPISecret: getEnv("INTERNAL_API_SECRET", ""),

		// Abuse detection ladder
		AbuseDetectionEnabled: getEnvBool("ABUSE_DETECTION_ENABLED", true),
		AbuseScanInterval:     getEnvDuration("ABUSE_SCAN_INTERVAL", 15*time.Minute),
		AbuseAutoSuspend:      getEnvBool("ABUSE_AUTO_SUSPEND", false),
		AbuseEnforce:          getEnvBool("ABUSE_ENFORCE", false),

		// Storage quota reconciliation
		UsageReconcileInterval: getEnvDuration("USAGE_RECONCILE_INTERVAL", 6*time.Hour),

		// Unified-auth signer URL. Required: an unset value must not silently
		// point a non-production deployment at the production signer.
		SignerURL: getEnvRequired("MAIL_SIGNER_URL"),

		SignerInternalURL:    getEnvRequired(sessionsended.EnvURL),
		SignerInternalSecret: getEnv(sessionsended.EnvSecret, ""),

		// Logging
		LogLevel: getEnv("LOG_LEVEL", "info"),

		// Environment
		Environment: getEnv("ENVIRONMENT", "development"),
	}, nil
}

// getEnv gets an environment variable with a default value
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// getEnvRequired gets a required environment variable
func getEnvRequired(key string) string {
	value := os.Getenv(key)
	if value == "" {
		panic(fmt.Sprintf("Required environment variable not set: %s", key))
	}
	return value
}

// getEnvInt gets an environment variable as an integer with a default value
func getEnvInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if intVal, err := strconv.Atoi(value); err == nil {
			return intVal
		}
	}
	return defaultValue
}

// getEnvBool gets an environment variable as a boolean with a default value
func getEnvBool(key string, defaultValue bool) bool {
	if value := os.Getenv(key); value != "" {
		if boolVal, err := strconv.ParseBool(value); err == nil {
			return boolVal
		}
	}
	return defaultValue
}

// getEnvDuration gets an environment variable as a Go duration ("15m", "6h")
// with a default value
func getEnvDuration(key string, defaultValue time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		// Zero is accepted and meaningful — callers use it to disable a periodic
		// job — but a negative value is always a mistake, so fall back.
		if d, err := time.ParseDuration(value); err == nil && d >= 0 {
			return d
		}
	}
	return defaultValue
}

// getEnvList gets an environment variable as a comma-separated list
func getEnvList(key string, defaultValue []string) []string {
	if value := os.Getenv(key); value != "" {
		var result []string
		for _, item := range splitString(value, ',') {
			item = strings.TrimSpace(item)
			if item != "" {
				result = append(result, item)
			}
		}
		return result
	}
	return defaultValue
}

// splitString splits a string by a separator
func splitString(s string, sep rune) []string {
	var result []string
	current := ""
	for _, c := range s {
		if c == sep {
			result = append(result, current)
			current = ""
		} else {
			current += string(c)
		}
	}
	if current != "" {
		result = append(result, current)
	}
	return result
}

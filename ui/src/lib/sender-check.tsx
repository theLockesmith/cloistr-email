/**
 * sender-check.tsx
 *
 * Shared between EmailPage and ConversationPage so a warning never shows on
 * one and not the other (design: "Conversations" > "Sender checks"). The
 * backend's `sender_check` column is set at receipt from SPF/DKIM/Nostr; see
 * specs/mail-core/design.md for the table this mirrors.
 */

export type SenderCheckNote = {
  level: 'warning' | 'quiet'
  text: string
} | null

/**
 * The note for a given sender_check value, or null when nothing extra is shown.
 */
export function senderCheckNote(senderCheck: string | undefined, address: string): SenderCheckNote {
  switch (senderCheck) {
    case 'failed':
      return { level: 'warning', text: `We could not confirm this message came from ${address}.` }
    case 'none':
    case undefined:
    case '':
      return { level: 'quiet', text: 'Sender not verified' }
    case 'nostr': // has the "Verified sender" badge (nostr_verified)
    case 'own': // a notice Mail wrote itself
      return null
    case 'domain':
      // It proves which domain sent it, not that the person or the text is honest.
      return { level: 'quiet', text: `Signed by ${address.slice(address.lastIndexOf('@') + 1).replace(/>$/, '')}` }
    case 'server': // unsigned, but sent by a server the domain names
      return { level: 'quiet', text: `Sent by a server of ${address.slice(address.lastIndexOf('@') + 1).replace(/>$/, '')}` }
    default:
      return { level: 'quiet', text: 'Sender not verified' }
  }
}

/**
 * Renders the note as the message page and conversation page both do:
 * a warning banner for 'failed', a quiet note otherwise, nothing when there
 * is nothing to add. Shown the same way collapsed or expanded — the caller
 * decides layout, this never hides the text.
 */
export function SenderCheckBadge({ senderCheck, address }: { senderCheck: string | undefined; address: string }) {
  const note = senderCheckNote(senderCheck, address)
  if (!note) return null
  if (note.level === 'warning') {
    return (
      <span
        role="alert"
        className="inline-flex items-center gap-1 px-2 py-0.5 text-xs rounded bg-cloistr-error/10 text-cloistr-error"
        title={note.text}
      >
        ⚠ {note.text}
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 text-xs rounded text-cloistr-text-muted">
      {note.text}
    </span>
  )
}

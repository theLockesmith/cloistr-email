import { describe, expect, it } from 'vitest'
import { senderCheckNote } from './sender-check'

describe('what is said about the sender', () => {
  it.each([
    ['domain', 'info@bank.example', 'quiet', 'Signed by bank.example'],
    ['domain', 'Bank <info@bank.example>', 'quiet', 'Signed by bank.example'],
    ['server', 'info@bank.example', 'quiet', 'Sent by a server of bank.example'],
    ['none', 'info@bank.example', 'quiet', 'Sender not verified'],
    [undefined, 'info@bank.example', 'quiet', 'Sender not verified'],
    ['something new', 'info@bank.example', 'quiet', 'Sender not verified'],
    ['failed', 'info@bank.example', 'warning', 'We could not confirm this message came from info@bank.example.'],
  ])('%s from %s', (check, address, level, text) => {
    expect(senderCheckNote(check, address)).toEqual({ level, text })
  })
  it.each(['nostr', 'own'])('%s adds nothing', (check) => expect(senderCheckNote(check, 'a@b.example')).toBeNull())
})

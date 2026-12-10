// @vitest-environment jsdom
/** The header's sign-out handler also tells Mail's own server. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

const captured = vi.hoisted(() => ({ onLogout: () => {} }))
// Like the real one: the token is gone from storage once this returns.
const logout = vi.hoisted(() => vi.fn(() => localStorage.removeItem('access_token')))

vi.mock('@cloistr/ui/components', async (importOriginal) => {
  const real = await importOriginal<typeof import('@cloistr/ui/components')>()
  return {
    ...real,
    useBackendAuth: () => ({ isAuthenticated: () => true, user: { pubkey: 'ab'.repeat(32) }, logout }),
    Header: ({ auth }: { auth: { onLogout: () => void } }) => {
      captured.onLogout = auth.onLogout
      return null
    },
  }
})

import Layout from './Layout'

describe('Layout session handling', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    logout.mockClear()
    fetchMock.mockReset()
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter initialEntries={['/inbox']}>
          <Layout />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })

  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
    localStorage.clear()
  })

  const serverCalls = () => fetchMock.mock.calls.filter(([url]) => String(url).endsWith('/api/v1/auth/logout'))

  it('sends the current token to the server, then clears the page', () => {
    localStorage.setItem('access_token', 'tok')
    fetchMock.mockResolvedValue(new Response('{}'))
    captured.onLogout()
    expect(serverCalls()).toHaveLength(1)
    expect(serverCalls()[0][1]).toMatchObject({
      method: 'POST',
      keepalive: true,
      headers: { Authorization: 'Bearer tok' },
    })
    expect(logout).toHaveBeenCalledOnce()
  })

  it('clears the page even when the server cannot be reached', async () => {
    localStorage.setItem('access_token', 'tok')
    fetchMock.mockRejectedValue(new Error('offline'))
    captured.onLogout()
    await Promise.resolve()
    expect(logout).toHaveBeenCalledOnce()
  })

  it('does not call the server without a token', () => {
    captured.onLogout()
    expect(serverCalls()).toHaveLength(0)
    expect(logout).toHaveBeenCalledOnce()
  })
})

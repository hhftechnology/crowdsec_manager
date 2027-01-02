import { type FormEvent, useState } from 'react'
import { useLocation } from 'wouter'
import { api } from '@/api/client'
import { Banner } from '@/components/Banner'
import { Button } from '@/components/Button'
import { Field } from '@/components/Field'
import { Input } from '@/components/Input'
import { Heading } from '@/components/Text'
import { session } from '@/lib/session'
import { Frame } from '@/parts/Frame'
import { noAnswer, waitFor } from './answers'

/** An ordinary sign-in page. Passkeys, two-step codes and company sign-in join it with People. */
export function SignIn() {
  const [, go] = useLocation()
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [tried, setTried] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setTried(true)
    if (!name || !password) return
    setBusy(true)
    setProblem('')
    try {
      const { response } = await api.POST('/session', { body: { name, password } })
      if (response.status === 401) {
        setProblem('The name or the password is wrong.')
        return
      }
      if (response.status === 429) {
        setProblem(`Too many tries. ${waitFor(Number(response.headers.get('Retry-After')))}`)
        return
      }
      if (!response.ok) {
        setProblem(noAnswer)
        return
      }
      // The server took the password, so the session that ended before is behind us: calls may go out again.
      session.reset()
      const me = await api.GET('/me')
      if (!me.data) {
        setProblem(noAnswer)
        return
      }
      session.signedIn(me.data)
      go('/all/home')
    } catch {
      setProblem(noAnswer)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Frame>
      <Heading level={1} size="2xl" className="pb-4">Sign in</Heading>
      <form noValidate onSubmit={(e) => void submit(e)} className="flex min-w-0 flex-col gap-3">
        {problem ? <Banner type="danger" title={problem} /> : null}
        <Field label="Name" error={tried && !name ? 'Enter your name.' : undefined}>
          <Input name="name" autoComplete="username" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Password" error={tried && !password ? 'Enter your password.' : undefined}>
          <Input name="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
        <Button className="hit" type="submit" appearance="primary" size="large" disabled={busy}>Sign in</Button>
        <p className="text-content-subtle">Locked out? Run <code className="font-mono text-sm">crowdsec-manager reset-admin</code> on the server.</p>
      </form>
    </Frame>
  )
}

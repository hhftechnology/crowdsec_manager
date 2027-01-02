import { Check } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { Link as RouterLink, useLocation } from 'wouter'
import { api } from '@/api/client'
import { Banner } from '@/components/Banner'
import { Button } from '@/components/Button'
import { Field } from '@/components/Field'
import { Icon } from '@/components/Icon'
import { Input } from '@/components/Input'
import { Heading } from '@/components/Text'
import { session } from '@/lib/session'
import { Frame } from '@/parts/Frame'
import { noAnswer, waitFor } from './answers'

const steps = ['Sign in', 'Find', 'Confirm', 'Test', 'Logs', 'Protect', 'Done']
const shortest = 12

/** How far setup is. The first step is this page; the others come with their own tasks. */
function Steps({ at }: { at: number }) {
  return (
    <ol className="flex flex-wrap gap-x-4 gap-y-2">
      {steps.map((name, i) => (
        <li key={name} aria-current={i === at ? 'step' : undefined} className={i === at ? 'flex items-center gap-2 font-semibold text-content-emphasized' : 'flex items-center gap-2 text-content-subtle'}>
          <span className={`inline-flex size-5 items-center justify-center rounded-full text-sm ${i < at ? 'bg-decorative-green-background text-decorative-green-foreground' : i === at ? 'bg-action-primary-background text-action-primary-foreground' : 'bg-decorative-neutral-background text-decorative-neutral-foreground'}`}>
            {i < at ? <Icon icon={Check} size="small" /> : i + 1}
          </span>
          <span className={i === at ? '' : 'hidden sm:inline'}>{name}</span>
        </li>
      ))}
    </ol>
  )
}

/**
 * First-run setup, step 1: the first admin, made with the code that only the server's log shows. After
 * reset-admin the same page gives that admin a new password, with the code the command printed. It
 * never shows who the admin is, because anyone can open it, and asks for no name: the admin keeps theirs.
 */
export function Setup({ reset = false }: { reset?: boolean }) {
  const [, go] = useLocation()
  const [code, setCode] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [tried, setTried] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setTried(true)
    if (!code.trim() || (!reset && !name.trim()) || password.length < shortest) return
    setBusy(true)
    setProblem('')
    try {
      // After reset-admin the admin keeps their name, so none is sent.
      const { data, response } = await api.POST('/setup', { body: reset ? { code: code.trim(), password } : { code: code.trim(), name: name.trim(), password } })
      if (data) {
        session.signedIn(data)
        go('/all/home')
        return
      }
      if (response.status === 429) setProblem(`Too many tries. ${waitFor(Number(response.headers.get('Retry-After')))}`)
      else setProblem(response.status === 403 ? 'code' : response.status === 409 ? 'done' : 'no answer')
    } catch {
      setProblem('no answer')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Frame>
      {reset ? null : <Steps at={0} />}
      <form noValidate onSubmit={(e) => void submit(e)} className={reset ? 'flex flex-col gap-3' : 'flex flex-col gap-3 pt-6'}>
        <Heading level={1} size="2xl">{reset ? 'Set a new admin password' : 'Welcome'}</Heading>
        <p>{reset ? 'Use the code that reset-admin printed on the server. It works for an hour.' : "Create the first admin account. The setup code is in this container's log."}</p>
        {problem === 'code' ? <Banner type="danger" title={reset ? 'This is not the code that reset-admin printed, or its hour is over. Run it again for a new one.' : 'This is not the code in the log. A restart makes a new one, so look at the newest lines.'} /> : null}
        {problem === 'done' ? <Banner type="info" title="An admin exists already." action={<Button className="hit" appearance="secondary" size="small" render={<RouterLink href="/sign-in" />}>Sign in</Button>} /> : null}
        {problem === 'no answer' ? <Banner type="danger" title={noAnswer} /> : null}
        {problem.startsWith('Too many') ? <Banner type="danger" title={problem} /> : null}
        <div className="flex min-w-0 flex-col gap-3">
          <Field label="Setup code" error={tried && !code.trim() ? 'Enter the code from the log.' : undefined}>
            <Input name="code" className="font-mono" placeholder="XXXXX-XXXXX-XXXXX-XXXXX" autoComplete="off" spellCheck={false} value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
          {reset ? null : <Field label="Your name" error={tried && !name.trim() ? 'Enter your name.' : undefined}>
            <Input name="name" autoComplete="username" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>}
          <Field label={reset ? 'New password' : 'Password'} description={tried && password.length < shortest ? undefined : 'At least 12 characters'} error={tried && password.length < shortest ? 'Use at least 12 characters.' : undefined}>
            <Input name="password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
        </div>
        <div className="flex items-center gap-2 pt-4">
          <span className="flex-1" />
          <Button className="hit" type="submit" appearance="primary" disabled={busy}>{reset ? 'Set password' : 'Create account'}</Button>
        </div>
      </form>
    </Frame>
  )
}

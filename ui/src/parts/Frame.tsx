import { ShieldCheck } from 'lucide-react'
import type { ReactNode } from 'react'
import { Icon } from '@/components/Icon'

/** The page around sign-in and setup: the name of the product above one card, in the middle. */
export function Frame({ children }: { children: ReactNode }) {
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-150 flex-col justify-center px-4 py-10">
      <div className="pb-6 font-bold text-content-emphasized"><span className="inline-flex items-center gap-2"><Icon icon={ShieldCheck} />CrowdSec Manager</span></div>
      <div className="rounded-container-outer border border-surface-border bg-surface-background-primary p-4 sm:p-6">{children}</div>
    </main>
  )
}

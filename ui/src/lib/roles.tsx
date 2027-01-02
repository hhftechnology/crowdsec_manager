import type { ReactNode } from 'react'
import { type Role, useSession } from './session'

const rank: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 }

/** Whether someone with role `has` may do what needs `need`. The server checks it again. */
export const can = (has: Role | undefined, need: Role) => has !== undefined && rank[has] >= rank[need]

/** Shows its children only to people whose role allows it, so a viewer sees no button that would fail. */
export function Can({ need, children }: { need: Role; children: ReactNode }) {
  const now = useSession()
  return now.state === 'signed-in' && can(now.person.role, need) ? children : null
}

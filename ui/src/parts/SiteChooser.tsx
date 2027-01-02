import { ChevronsUpDown, Layers, Server } from 'lucide-react'
import { useState } from 'react'
import { Link as RouterLink, useLocation } from 'wouter'
import { Badge } from '@/components/Badge'
import { Banner } from '@/components/Banner'
import { Button } from '@/components/Button'
import { Dialog } from '@/components/Dialog'
import { Icon } from '@/components/Icon'
import { Skeleton } from '@/components/Skeleton'
import { pathFor, useSite, useSites } from './SiteSwitcher'

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

// One row: a tile, the name with a line under it, and what to do at the end. The wireframe's list item.
function Row({ icon, name, about, end }: { icon: typeof Server; name: string; about: string; end: React.ReactNode }) {
  return (
    <li className="flex min-h-12 flex-wrap items-center gap-3 border-t border-surface-border py-2 first:border-t-0">
      <span className="inline-flex size-8 shrink-0 items-center justify-center rounded-container-inner bg-decorative-neutral-background text-decorative-neutral-foreground"><Icon icon={icon} /></span>
      <div className="min-w-28 flex-1">
        <div className="font-semibold text-content-emphasized">{name}</div>
        <div className="text-sm text-content-subtle">{about}</div>
      </div>
      {end}
    </li>
  )
}

/**
 * The button at the top of the menu that names the site of this address, and the list it opens. Choosing
 * a site keeps the page, so the same list is shown for the other site.
 */
export function SiteChooser({ collapsed = false }: { collapsed?: boolean }) {
  const [open, setOpen] = useState(false)
  const [path] = useLocation()
  const site = useSite()
  const sites = useSites()
  const label = `${site.name}. Change site`

  const choice = (slug: string, name: string) =>
    site.slug === slug
      ? <Button className="hit" appearance="secondary" size="small" onClick={() => setOpen(false)} aria-label={`Current: ${name}`}>Current</Button>
      : <Button className="hit" appearance="secondary" size="small" render={<RouterLink href={pathFor(slug, path)} />} aria-label={`Open ${name}`} onClick={() => setOpen(false)}>Open</Button>

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Dialog.Trigger
        aria-label={label}
        title={collapsed ? label : undefined}
        className={collapsed
          ? 'hit flex size-10 cursor-pointer items-center justify-center rounded-button border border-transparent text-nav-content-primary hover:bg-nav-item-background-hover'
          : 'hit flex h-10 w-full cursor-pointer items-center gap-2 rounded-button border border-surface-border bg-surface-background-primary px-3 text-left'}
      >
        <Icon icon={site.slug === 'all' ? Layers : Server} />
        {collapsed ? null : <>
          <span className="min-w-0 flex-1 truncate font-semibold text-content-emphasized">{site.name}</span>
          <Icon icon={ChevronsUpDown} />
        </>}
      </Dialog.Trigger>
      <Dialog.Popup>
        <div className="flex items-center justify-between gap-2">
          <Dialog.Title>Choose a site</Dialog.Title>
          <Dialog.Close className="hit" />
        </div>
        <Dialog.Body>
          {sites.isPending ? <Skeleton className="h-36 w-full" /> : sites.isError
            ? <Banner type="danger" title="The list of sites did not load" action={<Button className="hit" appearance="secondary" size="small" onClick={() => void sites.refetch()}>Try again</Button>}>The manager did not answer. Your sites keep running.</Banner>
            : <ul>
                <Row icon={Layers} name="All sites" about={`${count(sites.data.length, 'CrowdSec', 'CrowdSecs')}, ${count(sites.data.flatMap((s) => s.proxies).length, 'proxy', 'proxies')}`} end={choice('all', 'All sites')} />
                {sites.data.map((s) => (
                  <Row key={s.id} icon={Server} name={s.name} about={s.proxies.length ? count(s.proxies.length, 'proxy', 'proxies') : 'No proxy, firewall only'} end={<>{s.online ? null : <Badge color="red">Offline</Badge>}{choice(s.id, s.name)}</>} />
                ))}
              </ul>}
        </Dialog.Body>
        <div className="flex justify-end">
          <Dialog.Close render={<Button className="hit" appearance="primary">Done</Button>} />
        </div>
      </Dialog.Popup>
    </Dialog>
  )
}

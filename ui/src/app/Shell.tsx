import { useQuery } from '@tanstack/react-query'
import { Ban, BookOpen, FolderGit2, Info, LayoutDashboard, type LucideIcon, Menu, MessagesSquare, Route as RouteIcon, ScrollText, Search, Settings, Shield, ShieldCheck, Siren, SunMoon } from 'lucide-react'
import { Component, type ReactNode, Suspense, createElement, lazy, useMemo, useState } from 'react'
import { Link as RouterLink, useLocation } from 'wouter'
import { api } from '@/api/client'
import { AppShell } from '@/components/AppShell'
import { Badge } from '@/components/Badge'
import { Banner } from '@/components/Banner'
import { Button } from '@/components/Button'
import { Drawer } from '@/components/Drawer'
import { Icon } from '@/components/Icon'
import { NavItem, SideNav } from '@/components/Nav'
import { Skeleton } from '@/components/Skeleton'
import { Heading } from '@/components/Text'
import { TopBar } from '@/components/TopBar'
import { useLive } from '@/lib/live'
import { useMenu } from '@/lib/menu'
import { project } from '@/lib/project'
import { session, useSession } from '@/lib/session'
import { toggleTheme } from '@/lib/theme'
import { SiteChooser } from '@/parts/SiteChooser'
import { type Group, pages } from './routes'

const groupIcon: Record<Group, LucideIcon> = { Overview: LayoutDashboard, Threats: Siren, Protection: Shield, Proxy: RouteIcon, Logs: ScrollText, System: Settings }
const groups: Group[] = ['Overview', 'Threats', 'Protection', 'Proxy', 'Logs', 'System']
const links: [string, LucideIcon, string][] = [['Documentation', BookOpen, project.docs], ['Source on GitHub', FolderGit2, project.source], ['Community forum', MessagesSquare, project.forum]]

// The bar at the foot of a phone: these pages, in this order, once each exists, and More for the menu.
const quick: [path: string, name: string, icon: LucideIcon][] = [['home', 'Home', LayoutDashboard], ['alerts', 'Alerts', Siren], ['decisions', 'Bans', Ban], ['lookup', 'Lookup', Search]]
const bar = 'flex h-14 flex-col items-center justify-center gap-0.5 text-sm'

// /s/harbor/allowlists or /all/allowlists: the part before the page, and the page.
const split = (path: string) => {
  const m = /^(\/s\/[^/]+|\/all)\/([^/]*)/.exec(path)
  return { base: m?.[1] ?? '/all', page: m?.[2] || 'home' }
}

const useVersion = () => useQuery({
  queryKey: ['system', 'all', 'version'],
  queryFn: async () => {
    const { data, error } = await api.GET('/system/version')
    if (error) throw new Error(error.message)
    return data
  },
  staleTime: 60 * 60 * 1000,
})

const lazyPages = new Map(pages.map((p) => [p.path, lazy(p.load)]))

/** A page whose file could not be loaded even after the one reload. */
class PageError extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() { return { failed: true } }
  render() {
    if (!this.state.failed) return this.props.children
    return <Banner type="danger" title="This page did not load" action={<Button appearance="secondary" size="small" onClick={() => location.reload()}>Try again</Button>}>Your connection to the manager may have dropped. Nothing was changed.</Banner>
  }
}

/** The menu's pages, by group. The same tree is drawn in the rail and in the phone menu. */
function Pages({ base, current, onChoose }: { base: string; current: string; onChoose?: () => void }) {
  return groups.map((g) => {
    const mine = pages.filter((p) => p.group === g)
    if (!mine.length) return null
    return (
      <SideNav.Group key={g} label={g} startIcon={groupIcon[g]} defaultOpen={mine.some((p) => p.path === current)}>
        {mine.map((p) => <NavItem key={p.path} selected={p.path === current} render={<RouterLink href={`${base}/${p.path}`} onClick={onChoose} />}>{p.name}</NavItem>)}
      </SideNav.Group>
    )
  })
}

function Project() {
  const version = useVersion()
  return (
    <SideNav.Section header="Project">
      {links.map(([name, icon, href]) => <NavItem key={name} startIcon={icon} render={({ children, ...props }) => <a {...props} href={href} target="_blank" rel="noopener noreferrer">{children}</a>} aria-label={`${name} (opens in new tab)`}>{name}</NavItem>)}
      {version.data ? <NavItem startIcon={Info} render={<span />} end={version.data.newer ? <Badge color="blue">Update ready</Badge> : undefined}>{`Version ${version.data.version}`}</NavItem> : null}
    </SideNav.Section>
  )
}

function Person() {
  const now = useSession()
  const [, go] = useLocation()
  if (now.state !== 'signed-in') return null
  const signOut = async () => {
    await api.DELETE('/session').catch(() => undefined)
    session.signedOut()
    go('/')
  }
  return (
    <div className="flex items-center gap-2 border-t border-surface-border pt-2">
      <span aria-hidden className="inline-flex size-6 shrink-0 items-center justify-center rounded-full bg-decorative-purple-background text-xs font-semibold text-decorative-purple-foreground">{now.person.name.slice(0, 1)}</span>
      <span className="min-w-0 flex-1 truncate text-nav-content-primary">{now.person.name}</span>
      <Button appearance="ghost" startIcon={SunMoon} aria-label="Switch light and dark" onClick={toggleTheme} />
      <Button appearance="ghost" size="small" onClick={() => void signOut()}>Sign out</Button>
    </div>
  )
}

const Logo = () => <Icon icon={ShieldCheck} label="CrowdSec Manager" />

/** The frame around every page: the menu, the bar above the page, and the page itself. */
export function Shell() {
  useLive()
  const { closed, toggle } = useMenu()
  const [path] = useLocation()
  const { base, page } = split(path)
  const [phone, setPhone] = useState(false)
  const found = pages.find((p) => p.path === page)
  const view = found && lazyPages.get(found.path)
  const title = found?.name ?? 'Page not found'
  const top = useMemo(() => <SiteChooser collapsed={closed} />, [closed])

  return (
    <AppShell className="h-dvh">
      <SideNav aria-label="Main" className="max-lg:hidden" logo={<Logo />} collapsed={closed} onCollapsedChange={toggle} top={top} bottom={closed ? undefined : <Project />} utilities={closed ? undefined : <Person />}>
        <Pages base={base} current={page} />
      </SideNav>
      <Drawer side="left" open={phone} onOpenChange={setPhone}>
        <AppShell.Page>
          <TopBar
            start={<>
              <Drawer.Trigger render={<Button appearance="ghost" startIcon={Menu} aria-label="Menu" className="lg:hidden" />} />
              <Heading level={1} size="base">{title}</Heading>
            </>}
          />
          <AppShell.Content>
            {view
              ? <PageError key={page}><Suspense fallback={<Skeleton className="h-80 w-full" />}>{createElement(view)}</Suspense></PageError>
              : <div className="flex flex-col items-center gap-2 px-4 py-16 text-center">
                  <p className="max-w-96 text-content-subtle">There is no page at this address.</p>
                  <Button appearance="secondary" render={<RouterLink href={`${base}/home`} />}>Open the overview</Button>
                </div>}
          </AppShell.Content>
          <nav aria-label="Quick" className="grid shrink-0 grid-cols-5 bg-nav-background lg:hidden">
            {quick.filter(([p]) => pages.some((x) => x.path === p)).map(([p, name, icon]) => (
              <RouterLink key={p} href={`${base}/${p}`} aria-current={p === page ? 'page' : undefined} className={`${bar} ${p === page ? 'font-semibold text-nav-content-primary' : 'text-nav-content-subtle'}`}><Icon icon={icon} size="large" />{name}</RouterLink>
            ))}
            <Drawer.Trigger className={`${bar} col-start-5 cursor-pointer text-nav-content-subtle`}><Icon icon={Menu} size="large" />More</Drawer.Trigger>
          </nav>
        </AppShell.Page>
        <Drawer.Popup label="Menu" width={248}>
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2 font-bold text-content-emphasized"><Icon icon={ShieldCheck} />CrowdSec Manager</span>
            <Drawer.Close label="Close menu" />
          </div>
          <Drawer.Body>
            <SiteChooser />
            <nav aria-label="Menu pages" className="flex flex-col gap-2 pt-3"><Pages base={base} current={page} onChoose={() => setPhone(false)} /></nav>
            <Project />
            <Person />
          </Drawer.Body>
        </Drawer.Popup>
      </Drawer>
    </AppShell>
  )
}

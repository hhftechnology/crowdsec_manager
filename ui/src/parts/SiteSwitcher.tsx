import { useQuery } from '@tanstack/react-query'
import { useLocation } from 'wouter'
import { api } from '@/api/client'

// The site is in the address, so a link or a reload keeps it: /s/harbor/... for one, /all/... for all.
const parse = (path: string) => /^\/s\/([^/]+)(\/.*)?$/.exec(path) ?? /^\/all()(\/.*)?$/.exec(path)

/** The same page for another site, or for all sites. */
export const pathFor = (slug: string, current: string) => {
  const rest = parse(current)?.[2] || '/home'
  return (slug === 'all' ? '/all' : `/s/${encodeURIComponent(slug)}`) + rest
}

/** Every site as the server sees it. Loaded again when a site goes offline or comes back. */
export const useSites = () => useQuery({
  queryKey: ['site', 'all', 'capabilities'],
  queryFn: async () => {
    const { data, error } = await api.GET('/system/capabilities')
    if (error) throw new Error(error.message)
    return data.sites
  },
})

/** The site of this address. slug is the word all for all sites together. */
export function useSite(): { slug: string; name: string; online: boolean } {
  const [path] = useLocation()
  const m = parse(path)
  const slug = m?.[1] ? decodeURIComponent(m[1]) : 'all'
  const sites = useSites()
  if (slug === 'all') return { slug, name: 'All sites', online: true }
  const s = sites.data?.find((x) => x.id === slug)
  return { slug, name: s?.name ?? slug, online: s?.online ?? false }
}

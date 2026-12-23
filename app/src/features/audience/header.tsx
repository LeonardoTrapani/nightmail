import type { ReactNode } from 'react'
import { Filter, List, Tags, Users } from 'lucide-react'
import { useLocation } from 'react-router'
import { Icon, PageHeader, SubNav } from '../../components/ui'

const sections = [{ to: '/audience', label: 'Contacts', icon: Users }, { to: '/audience/lists', label: 'Lists', icon: List }, { to: '/audience/segments', label: 'Segments', icon: Filter }, { to: '/audience/topics', label: 'Topics', icon: Tags }]

// Contacts, lists, segments and topics share one page; each section keeps its own URL and is chosen in the page's side
// selector, under its header.
export function AudienceFrame({ actions, children, busy }: { actions?: ReactNode; children: ReactNode; busy?: string }) {
  const { pathname } = useLocation()
  return <SubNav className="audience-page" label="Audience sections" busy={busy} header={<PageHeader title="Audience" actions={actions} />}
    groups={[{ items: sections.map(section => ({ to: section.to, label: section.label, lead: <Icon icon={section.icon} />, current: pathname === section.to })) }]}>{children}</SubNav>
}

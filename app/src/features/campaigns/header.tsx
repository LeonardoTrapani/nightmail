import type { ReactNode } from 'react'
import { LayoutTemplate, Send } from 'lucide-react'
import { useLocation } from 'react-router'
import { Icon, PageHeader, SubNav } from '../../components/ui'
import { useCompactShell } from '../../lib/media'

const sections = [{ to: '/campaigns', label: 'Campaigns', icon: Send }, { to: '/campaigns/templates', label: 'Templates', icon: LayoutTemplate }]

// Campaigns and the templates they start from share one page; each section keeps its own URL and is chosen in the
// shell's sidebar (the page's picker below 900px), under its header.
export function CampaignsFrame({ actions, children, busy }: { actions?: ReactNode; children: ReactNode; busy?: string }) {
  const { pathname } = useLocation()
  const compact = useCompactShell()
  const title = compact ? 'Campaigns' : sections.find(section => pathname === section.to)?.label ?? 'Campaigns'
  return <SubNav inSidebar className="campaigns-page" label="Campaign sections" busy={busy} header={<PageHeader title={title} actions={actions} />}
    groups={[{ items: sections.map(section => ({ to: section.to, label: section.label, lead: <Icon icon={section.icon} />, current: pathname === section.to })) }]}>{children}</SubNav>
}

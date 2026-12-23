import { AtSign, Send, Workflow } from 'lucide-react'
import { useSearchParams } from 'react-router'
import { Button, ControlSkeleton, Icon, PageHeader, Skeleton, SkeletonText, SubNav, type SubNavItem } from '../../components/ui'
import { useWorkspaceAccess } from '../../data/context'
import { useCompactShell } from '../../lib/media'
import { concepts } from './concepts'

// Mail routing's loading block, shared between the route skeleton (before the inbound chunk and its CSS arrive) and the
// page while its first overview read is in flight. Shared classes only, so nothing shifts when the feature CSS loads.
export function ReceivingBodySkeleton() {
  return <div className="stack" aria-hidden="true">
    <ControlSkeleton width="min(320px, 100%)" />
    <Skeleton height={440} />
  </div>
}

// Mail routing's frame as the page draws it before its overview arrives, over the page's own loading block.
export function ReceivingRouteSkeleton() {
  const { canAdminister } = useWorkspaceAccess()
  const compact = useCompactShell()
  const [params] = useSearchParams()
  const asked = params.get('tab') ?? ''
  const tab = asked === 'rules' || asked === 'rituals' ? 'rules' : asked === 'destinations' || asked === 'endpoints' ? 'destinations' : 'addresses'
  const items: SubNavItem[] = [
    { id: 'addresses', label: concepts.addresses.title, lead: <Icon icon={AtSign} />, current: tab === 'addresses', onSelect: () => {} },
    ...(canAdminister ? [
      { id: 'rules', label: concepts.rules.title, lead: <Icon icon={Workflow} />, current: tab === 'rules', onSelect: () => {} },
      { id: 'destinations', label: concepts.destinations.title, lead: <Icon icon={Send} />, current: tab === 'destinations', onSelect: () => {} },
    ] : []),
  ]
  return <SubNav inSidebar label="Mail routing" busy="Loading receiving"
    header={<PageHeader title={compact ? 'Mail routing' : concepts[canAdminister ? tab : 'addresses'].title} actions={canAdminister && <Button variant="primary" disabled>New address</Button>} />}
    groups={[{ items }]}>
    <ReceivingBodySkeleton />
  </SubNav>
}

/** A page under Mail routing as it draws before its data: its header and back link. A numeric title is the width of a
 *  name still loading. */
export function ReceivingPageSkeleton({ title, backTo }: { title: string | number; backTo: string }) {
  return <div className="stack inbound-stack">
    <PageHeader title={typeof title === 'number' ? <SkeletonText width={title} lineHeight={28} /> : title} backTo={backTo} />
  </div>
}

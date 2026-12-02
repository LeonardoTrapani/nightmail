import { Button, ControlSkeleton, PageHeader, SkeletonText, TableSkeleton, type SkeletonColumn } from '../../components/ui'
import { useWorkspaceAccess } from '../../data/context'
import { useSendersOn } from '../../data/senders'

// A sender's card: its name, its status beside it, then its daily limit and its domains; the actions are in the row's menu.
export const senderColumns: SkeletonColumn[] = [
  { key: 'name', label: 'Sender', skeleton: <SkeletonText width="40%" />, card: 'title' },
  { key: 'status', label: 'Status', width: 120, skeleton: <SkeletonText width={56} />, card: 'aside' },
  { key: 'limit', label: 'Daily limit', width: 200, skeleton: <SkeletonText width={120} />, card: 'line' },
  { key: 'domains', label: 'Domains', width: '28%', skeleton: <SkeletonText width="60%" />, card: 'line' },
  { key: 'actions', label: '', align: 'right', width: 64, skeleton: <ControlSkeleton width={32} />, card: 'end' },
]
// No rules of its own: the page and the layout-shift checker find the table by it.
export const sendersTableClass = 'senders-table'
// Nothing while senders are off (the page says Page not found), and no table for a member (the page is the locked one).
export function SendersRouteSkeleton() {
  const on = useSendersOn(), { canAdminister } = useWorkspaceAccess()
  if (!on || !canAdminister) return null
  return <div className="stack"><PageHeader title="Senders" actions={<Button variant="primary" disabled>Create sender</Button>} /><TableSkeleton columns={senderColumns} rows={4} className={sendersTableClass} /></div>
}

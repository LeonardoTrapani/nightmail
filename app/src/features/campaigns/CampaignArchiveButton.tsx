import { Archive, ArchiveRestore } from 'lucide-react'
import { useApiMutation } from '../../data/context'
import { invalidate } from '../../data/invalidation'
import { campaignActive, type Campaign, errorText } from '../../data/types'
import { Button, IconButton, useToast } from '../../components/ui'

export function CampaignArchiveButton({ campaign, compact = false, onSuccess }: { campaign: Campaign; compact?: boolean; onSuccess?: () => void }) {
  const archived = Boolean(campaign.archivedAt)
  const active = !archived && campaignActive(campaign)
  const toast = useToast()
  const mutation = useApiMutation((api, value: boolean) => api.campaigns.setArchived({ id: campaign.id, archived: value }), archived ? 'Campaign restored' : 'Campaign archived', false, invalidate.campaignArchive, campaign.id)
  const label = archived ? 'Restore campaign' : 'Archive campaign'
  // Say why the button is unavailable and what to do instead.
  const title = active ? (['preparing', 'scheduled'].includes(campaign.status) && (campaign.delivery?.expanded ?? 0) === 0 ? 'Unschedule it before archiving: open it and choose Unschedule' : 'Cancel it or let it finish before archiving') : label
  async function update() {
    if (active || mutation.isPending) return
    try { await mutation.mutateAsync(!archived); onSuccess?.() }
    catch (error) { toast(errorText(error, 'Couldn’t update this campaign.'), 'error') }
  }
  return compact
    ? <IconButton label={`${archived ? 'Restore' : 'Archive'} ${campaign.name}`} title={title} disabled={active} loading={mutation.isPending} onClick={event => { event.stopPropagation(); void update() }}>{archived ? <ArchiveRestore size={16} /> : <Archive size={16} />}</IconButton>
    : <Button variant="secondary" size="sm" title={title} disabled={active} loading={mutation.isPending} onClick={() => void update()}>{label}</Button>
}

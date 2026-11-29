import { campaignEditable, type Campaign } from '../../data/types'
import { date } from '../../lib/format'

/** A campaign that still opens in the composer: a draft (or a failed send it can fix) that isn't archived. */
export const campaignWritable = (campaign: Pick<Campaign, 'archivedAt' | 'status' | 'delivery'>) => !campaign.archivedAt && campaignEditable(campaign)
/** A campaign's composer or its review. */
export const campaignRoute = (campaign: Pick<Campaign, 'id'>, view: 'edit' | 'review') => `/campaigns/${encodeURIComponent(campaign.id)}/${view}`
/** Where a row of campaigns or a newsletter's issues opens: the composer while it can be written, else the review. */
export const campaignPath = (campaign: Campaign) => campaignRoute(campaign, campaignWritable(campaign) ? 'edit' : 'review')
/** A campaign's (or a newsletter's) day, with the year only when it isn't this one: "Mar 4", "Dec 30, 2025". */
export const day = (value: string) => date(value, { month: 'short', day: 'numeric', ...(new Date(value).getFullYear() === new Date().getFullYear() ? {} : { year: 'numeric' }) })

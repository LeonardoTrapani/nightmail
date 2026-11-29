import type { ReactNode } from 'react'
import { Inbox, Send } from 'lucide-react'
import { Button, Icon, Identifier, KeyValues, PageHeader } from '../../components/ui'
import { imapPorts, SmtpUsername, smtpPorts, useMailServers } from '../docs/mail-settings'

const ports = (text: string) => text.replace(' or ', ' · ')
const note = (text: string) => <span className="mail-card__note">{text}</span>
const host = (value: string, protocol: string) => <Identifier value={value} head={value.length} copyLabel={`Copy ${protocol} server`} />
const server = (value: string, protocol: string, text: string) => <span className="mail-card__server">{host(value, protocol)}<span className="mail-card__ports">{ports(text)}</span></span>

export const SmtpImapHeader = () => <PageHeader title="SMTP & IMAP" subtitle={<p className="mail-page__intro">Send mail from any SMTP client or connect an IMAP mail app to your inboxes.</p>} />

/** SMTP & IMAP's two cards: what an app's SMTP settings take, and what a mail app takes to read and send as an inbox,
 *  each ending in the button that makes its password. Without `onCreate` (the page loading) the buttons wait, disabled,
 *  where they will be. #smtp and #imap name them. */
export function MailCards({ onCreate }: { onCreate?: (kind: 'smtp' | 'app') => void }) {
  const servers = useMailServers()
  if (!servers) return null
  return <div className="mail-cards">
    <MailCard id="smtp" icon={Send} title="Outbound SMTP" purpose="Send from any app or service that speaks SMTP."
      items={[['Host', host(servers.smtp, 'SMTP')], ['Ports', ports(smtpPorts)], ['Username', <SmtpUsername />], ['Password', note('An SMTP login')]]}
      action={<Button disabled={!onCreate} onClick={() => onCreate?.('smtp')}>Create SMTP login</Button>} />
    <MailCard id="imap" icon={Inbox} title="Inbox IMAP & SMTP" purpose="Read and send as an inbox from a mail app."
      items={[['IMAP server', server(servers.imap, 'IMAP', imapPorts)], ['SMTP server', server(servers.smtp, 'SMTP', smtpPorts)], ['Username', note('The inbox’s address')], ['Password', note('An app password')]]}
      action={<Button disabled={!onCreate} onClick={() => onCreate?.('app')}>Create app password</Button>} />
  </div>
}

function MailCard({ id, icon, title, purpose, items, action }: { id: string; icon: typeof Send; title: string; purpose: string; items: [ReactNode, ReactNode][]; action: ReactNode }) {
  return <section id={id} className="mail-card" aria-labelledby={`${id}-title`}>
    <div className="mail-card__head"><Icon icon={icon} /><div className="mail-card__text"><h2 id={`${id}-title`}>{title}</h2><p>{purpose}</p></div></div>
    <KeyValues className="mail-settings mail-card__facts" items={items} />
    <div className="mail-card__foot">{action}</div>
  </section>
}

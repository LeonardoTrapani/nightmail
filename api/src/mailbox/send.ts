import { and, eq, inArray, sql, type SQL } from 'drizzle-orm';
import type { S3Client } from '@aws-sdk/client-s3';
import { serialize, type DefaultTreeAdapterMap } from 'parse5';
import { boundedHtmlFragment } from '../sending/bounded-html.js';
import { ApiError, ModuleLoadError, wrapModuleLoad } from '../core/errors.js';
import { isSimulatedSes } from '../core/ses.js';
import { digest, id, rowId } from '../core/http.js';
import { log } from '../log.js';
import type { Actor, DbExecutor, Runtime } from '../core/types.js';
import {mimeIndex} from './mime-index.js';
import { attachmentLinks, attachments as sendingAttachments, emails } from '../db/sending.js';
import { splitThreadingHeaders } from '../sending/custom-headers.js';
import { domains } from '../db/operations.js';
import { regionalSending } from '../domains/claims.js';
import { resolveDomainSender } from '../senders/gate.js';
import { lockSendScope } from '../sending/scope.js';
import { actorJson, admission, admitted, type Admitted, type Refused } from '../sending/admission.js';
import { claimReceives, claimSends, connectionReady, poolReceives } from '../core/states.js';
import { mailAttachments, mailboxAddresses, mailboxDomains, mailboxes, mailboxMessages, mailMessages, mailThreads, type MailAddress, type SendLimits } from '../db/mailbox.js';
import { recordEvents, mailboxEventCtes } from './events.js';
import { hostedMailBucket, isS3Bucket, mailKey, readMailBytes, sentMailKey, withMailObjects } from './objects.js';
import { readableMailboxKey } from './setup.js';
import { attachToMailboxes, htmlToPlain, messageIdList, normalizeSubject, permanentMailbox, replyOnlyInbox, sesMessageId, snippetOf, type Scope } from './store.js';
import type { SendRequest } from '../sending/schemas.js';
import type { MailboxSendRequest, Prescreen } from '../sending/front-door.js';
import { decodeBase64, displayNameAllowed, MAX_JSON_ATTACHMENT_BYTES, mib, validateAttachment } from '../sending/outbound-content.js';
import { SEND_LIMITS } from '../sending/limits.js';
import { withMemory } from '../core/isolate-memory.js';
import { productName } from '../brand.js';
import { capabilityPattern, FORWARD_CONFIRM_TOKEN, SIGNIN_LINK_TOKEN } from '../core/capabilities.js';
import { builtinRefusal, isBuiltinHost } from '../domains/builtin-domain.js';
import { ownsUploadKey, uploadKey } from '../core/storage-keys.js';

/** An address or inbox has no hourly or daily send cap: the workspace's sending limits apply (standing, pacing, the
 * evaluation). Only the loop guards are per address. perHour and perDay are deprecated and shown as set (these values
 * when never set); 0 in either still turns sending off. */
export const DEFAULT_SEND_LIMITS: SendLimits = { perHour: 100, perDay: 1000, perRecipientPerHour: 20, perThreadPer10Minutes: 10 };
export const sendLimitsFor = (mailbox: typeof mailboxes.$inferSelect): SendLimits => ({ ...DEFAULT_SEND_LIMITS, ...mailbox.sendLimits });
const MAX_TOTAL_ATTACHMENT_BYTES = SEND_LIMITS.attachmentBytes;
// Local parts that never read replies (RFC 3834 recommends not auto-replying to these).
export const NO_REPLY = /^(?:no-?reply|do-?not-?reply|donotreply|mailer-daemon|postmaster|bounces?)(?:[+._-].*)?@/i;

/** Inline base64 content, an upload or received file by ID, or a file decoded only when it is stored (a mail app's
 *  submission, protocol-submit.ts submittedFile), so a message's files are held one at a time. */
export type AttachmentInput = { content: string; filename: string; contentType?: string; disposition?: 'attachment' | 'inline'; contentId?: string } | { id: string }
  | { bytes: () => Uint8Array; filename: string; contentType: string; disposition: 'attachment' | 'inline'; contentId?: string };
type ResolvedAttachment = typeof sendingAttachments.$inferSelect;
type MailboxRow = typeof mailboxes.$inferSelect;
type MessageRow = typeof mailMessages.$inferSelect;
/** Resolve to immutable sending uploads before admission, never inside a message transaction. */
export async function resolveAttachments(runtime:Runtime, mailbox:Pick<MailboxRow,'id'|'workspaceId'|'domainId'>, items:AttachmentInput[],from:string):Promise<ResolvedAttachment[]> {
  const scope={workspaceId:mailbox.workspaceId}, out:ResolvedAttachment[]=[];
  // Before any attachment is written outside PostgreSQL: the send admission decision, checking only, on the sender
  // in the mailbox domain's region. The send itself is decided again in its transaction.
  if(items.length && runtime.config.multiTenant){
    // A built-in domain sends no attachments (send_admission refuses them too): say so before any file is stored.
    if(isBuiltinHost(runtime.config,from.split('@')[1]!)) throw builtinRefusal(runtime.config,{code:'BUILTIN_DOMAIN_UNSUPPORTED',field:'attachments',host:from.split('@')[1]!.toLowerCase()});
    const region=regionalSending(runtime) ? sql`NULL::text` : sql`(SELECT region FROM mailbox_domains d WHERE d.id=${mailbox.domainId} AND d.workspace_id=${scope.workspaceId})`;
    const mail=sql`jsonb_build_object('mails',jsonb_build_array(jsonb_build_object('host',${from.split('@')[1]!.toLowerCase()}::text,'region',${region},'kind','transactional','attachments','[]'::jsonb,'bodyBytes',0)))`;
    const check=await admission(runtime,scope.workspaceId,actorJson({keyId:'',domains:[]}),{stage:'send',locks:'none'},mail);
    admitted(runtime,(await runtime.db.execute<{s:Admitted|Refused}>(sql`SELECT ${check} AS s`)).rows[0]!.s,scope.workspaceId);
  }
  for(const item of items){
    if ('bytes' in item){
      const { storeAttachmentBytes } = await wrapModuleLoad(() => import('../sending/mime.js'));
      out.push(await storeAttachmentBytes(runtime,scope,{filename:item.filename,contentType:item.contentType,disposition:item.disposition,contentId:item.contentId},item.bytes()));
    } else if ('content' in item){
      const { storeAttachmentBytes } = await wrapModuleLoad(() => import('../sending/mime.js'));
      const metadata={filename:item.filename,contentType:item.contentType??'application/octet-stream',contentId:item.contentId,disposition:item.disposition},bytes=decodeBase64(item.content,'attachments');
      validateAttachment({...metadata,disposition:metadata.disposition??'attachment'},bytes,MAX_JSON_ATTACHMENT_BYTES);
      out.push(await storeAttachmentBytes(runtime,scope,metadata,bytes));
    } else if(item.id.startsWith('matt_')){
      const { storeAttachmentBytes } = await wrapModuleLoad(() => import('../sending/mime.js'));
      const [file]=await runtime.db.select({file:mailAttachments,region:mailMessages.region}).from(mailAttachments).innerJoin(mailMessages,eq(mailMessages.id,mailAttachments.messageId))
        .innerJoin(mailboxMessages,and(eq(mailboxMessages.messageId,mailAttachments.messageId),eq(mailboxMessages.mailboxId,mailbox.id))).where(and(eq(mailAttachments.workspaceId,scope.workspaceId),eq(mailAttachments.id,item.id),sql`coalesce(${mailMessages.verdicts}->>'virus',CASE WHEN ${mailMessages.direction}='outbound' THEN 'PASS' END)='PASS'`));
      if(!file?.region) throw new ApiError(404,'ATTACHMENT_NOT_FOUND','The attachment was not found in this mailbox.','attachments');
      // The file and its stored copy count against the isolate's memory budget (isolate-memory.ts).
      out.push(await withMemory(await mailCopyReservation(runtime,scope.workspaceId,file.file),async()=>storeAttachmentBytes(runtime,scope,{filename:file.file.filename,contentType:file.file.contentType,disposition:file.file.disposition,contentId:file.file.contentId??undefined},
        await mailAttachmentBytes(runtime,scope.workspaceId,file.region!,file.file))));
    } else {
      const [source]=await runtime.db.select().from(sendingAttachments).where(and(eq(sendingAttachments.workspaceId,scope.workspaceId),eq(sendingAttachments.id,item.id)));
      if(!source || !ownsUploadKey(scope.workspaceId,source))throw new ApiError(404,'ATTACHMENT_NOT_FOUND','The upload was not found.','attachments');
      out.push(source);
    }
    if(out.reduce((sum,file)=>sum+file.size,0)>MAX_TOTAL_ATTACHMENT_BYTES)throw new ApiError(413,'ATTACHMENT_LIMIT_EXCEEDED',`Attachments may not exceed ${mib(MAX_TOTAL_ATTACHMENT_BYTES)} combined.`,'attachments');
  }
  return out;
}
/** What reading one stored file and writing a copy of it holds: the file, a copy the store may make, and slack. */
export const copyReservation = (bytes: number) => bytes * 2.15 + 1024 * 1024;
/** What mailAttachmentBytes and storing a copy hold: the file and its copy, or the largest file of its message when a
 * sent message's archive is still pending, since mailAttachmentBytes finishes that archive (one file at a time) first. */
export async function mailCopyReservation(runtime:Runtime,wid:string,file:typeof mailAttachments.$inferSelect){
  if(!file.sourceId)return copyReservation(file.sizeBytes);
  const [pending]=await runtime.db.select({largest:sql<string|null>`max(${sendingAttachments.size})`}).from(mailAttachments)
    .innerJoin(sendingAttachments,and(eq(sendingAttachments.id,mailAttachments.sourceId),eq(sendingAttachments.workspaceId,wid)))
    .where(and(eq(mailAttachments.workspaceId,wid),eq(mailAttachments.messageId,file.messageId)));
  return copyReservation(Math.max(file.sizeBytes,Number(pending?.largest??0)));
}
/** A stored attachment's bytes (received, or a sent copy archived from its upload), read from the mail store. At most 25 MiB. */
export async function mailAttachmentBytes(runtime:Runtime,wid:string,region:string,file:typeof mailAttachments.$inferSelect):Promise<Uint8Array>{
  try {
    if(file.sizeBytes>MAX_TOTAL_ATTACHMENT_BYTES)throw new ApiError(413,'ATTACHMENT_LIMIT_EXCEEDED','The attachment is too large.');
    return await withMailObjects(runtime,wid,region,file.bucket,async(objects,s3)=>{
      if(file.sourceId) await archiveMailboxFiles(runtime,wid,file.messageId,s3);
      const key=s3 ? await readableMailboxKey(runtime,wid,region,file.bucket,file.storageKey,'att',runtime.db,s3) : file.storageKey;
      const object=await objects.get(key);if(!object)throw new Error('Missing attachment');
      return readMailBytes(object,file.sizeBytes,MAX_TOTAL_ATTACHMENT_BYTES);
    });
  } catch (e) {if(e instanceof ModuleLoadError || e instanceof ApiError) throw e; throw new ApiError(503,'ATTACHMENT_UNAVAILABLE','The attachment could not be read.','attachments',true);}
}

/** Post-commit archival. If the request dies, the upload remains pinned and a download can finish the exact same copy. */
export async function archiveMailboxFiles(runtime:Runtime,wid:string,messageId:string,client?:S3Client){
  const rows=await runtime.db.select({file:mailAttachments,source:sendingAttachments,region:mailMessages.region}).from(mailAttachments)
    .innerJoin(mailMessages,and(eq(mailMessages.id,mailAttachments.messageId),eq(mailMessages.workspaceId,wid)))
    .innerJoin(sendingAttachments,and(eq(sendingAttachments.id,mailAttachments.sourceId),eq(sendingAttachments.workspaceId,wid)))
    .where(and(eq(mailAttachments.workspaceId,wid),eq(mailAttachments.messageId,messageId)));
  if(!rows.length)return;
  const {region,file:first}=rows[0]!;
  if(!region || rows.some(r=>r.file.bucket!==first.bucket))throw new ApiError(404,'MAILBOX_OBJECT_NOT_FOUND','Inconsistent storage binding.');
  const {verifiedAttachment}=await wrapModuleLoad(()=>import('../sending/mime.js'));
  // One file at a time: the largest file and its stored copy count against the isolate's budget (isolate-memory.ts).
  await withMemory(copyReservation(Math.max(...rows.map(r=>r.source.size))),()=>withMailObjects(runtime,wid,region,first.bucket,async objects=>{for(const {file,source} of rows){
    if(!ownsUploadKey(wid,source) || source.checksum!==file.sha256)throw new ApiError(404,'MAILBOX_OBJECT_NOT_FOUND','Invalid archive source.');
    const bytes=await verifiedAttachment(runtime,source);
    await objects.put(file.storageKey,bytes,file.contentType);
  }},{client}));
  await runtime.db.execute(sql`WITH copied AS (UPDATE mail_attachments SET source_attachment_id=NULL WHERE workspace_id=${wid} AND message_id=${messageId} AND source_attachment_id IS NOT NULL RETURNING id)
    DELETE FROM sending_attachment_links l USING copied c WHERE l.workspace_id=${wid} AND l.owner_type='mailbox' AND l.owner_id=c.id`);
}
export async function finishMailboxArchive(runtime:Runtime,wid:string,messageId:string){
  try{await archiveSentMessage(runtime,wid,messageId);}catch{log('warn',{code:'MAILBOX_ARCHIVE_DEFERRED',messageId});}
}

/** Render the accepted reply, never resubmit it. The send transaction enqueues a retry
 * before commit. Both the object name and its bytes are stable on replay. */
export async function archiveSentMessage(runtime:Runtime,wid:string,mid:string){
  await archiveMailboxFiles(runtime,wid,mid);
  const [m]=await runtime.db.select().from(mailMessages).where(and(eq(mailMessages.id,mid),eq(mailMessages.workspaceId,wid),eq(mailMessages.direction,'outbound')));
  if(!m?.rawBucket||!m.senderMailboxId||!m.region||m.rawKey||m.lifecycle==='default')return;
  const key=isS3Bucket(m.rawBucket)?`workspaces/${wid}/raw/sent/${mid}.eml`:mailKey(wid,m.lifecycle==='kept'?'kept':'ephemeral',m.senderMailboxId,mid);
  const files=await runtime.db.select().from(mailAttachments).where(and(eq(mailAttachments.workspaceId,wid),eq(mailAttachments.messageId,mid))).orderBy(mailAttachments.id);
  const {inlineMessage}=await import('../sending/mime.js');
  // Its peak, reserved from the isolate's budget (isolate-memory.ts): the files, then the Sent message built from them
  // (1.37 times the files, plus the body as quoted-printable: up to 9 bytes for each character) beside the body's own
  // strings. The files are let go before the message is stored. To R2 it streams, so there is no third copy; an S3
  // client may copy the message it is handed, so there the peak is two messages. The files' own archive above held its
  // share and is done.
  const fileBytes=files.reduce((n,f)=>n+f.sizeBytes,0),bodyChars=(m.html?.length??0)+(m.text?.length??0),streamed=m.rawBucket.startsWith('r2:');
  await withMemory(fileBytes*(streamed?2.45:2.85)+bodyChars*(streamed?12:21)+1024*1024,()=>withMailObjects(runtime,wid,m.region!,m.rawBucket!,async objects=>{
    const parts=[];let total=0;
    for(const f of files){
      if(f.bucket!==m.rawBucket||(total+=f.sizeBytes)>MAX_TOTAL_ATTACHMENT_BYTES)throw new Error('Invalid Sent attachment binding');
      const object=await objects.get(f.storageKey);if(!object)throw new Error('Missing Sent attachment');
      parts.push({FileName:f.filename,ContentType:f.contentType,ContentId:f.contentId??undefined,ContentDisposition:f.disposition==='inline'?'INLINE' as const:'ATTACHMENT' as const,RawContent:await readMailBytes(object,f.sizeBytes,MAX_TOTAL_ATTACHMENT_BYTES)});
    }
    let wire:Uint8Array|null=inlineMessage({kind:'transactional',from:m.fromAddress,fromName:m.fromName??undefined,to:m.to.map(a=>a.address),cc:m.cc.map(a=>a.address),bcc:[],replyTo:m.replyTo.map(a=>a.address),subject:m.subject,html:m.html??undefined,text:m.text??undefined,region:m.region!,tracking:false,attachments:[],headers:m.headers.map(h=>({Name:h.name,Value:h.value}))},parts,{id:mid,date:m.receivedAt});
    parts.length=0;
    const size=wire.length,index=JSON.stringify(mimeIndex(wire));
    let at=0;
    const stream=new ReadableStream<Uint8Array>({pull(c){if(!wire||at>=size){wire=null;c.close();return;}const next=Math.min(size,at+1024*1024);c.enqueue(wire.subarray(at,next));at=next;},cancel(){wire=null;}});
    await objects.put(key,streamed?{stream,length:size}:wire,'message/rfc822');
    wire=null;
    const done=await runtime.db.execute(sql`WITH updated AS (UPDATE mail_messages SET raw_key=${key},size_bytes=${size},mime=${index}::jsonb WHERE workspace_id=${wid} AND id=${mid} AND raw_key IS NULL RETURNING sender_mailbox_id), usage AS (UPDATE inbox_state s SET bytes=bytes+${size} FROM updated WHERE s.inbox_id=sender_mailbox_id AND EXISTS(SELECT FROM mailbox_messages WHERE mailbox_id=s.inbox_id AND message_id=${mid})) SELECT FROM mail_messages WHERE workspace_id=${wid} AND id=${mid}`);
    if(!done.rowCount)await objects.delete([key]);
  }));
}

const wireId = (v: string, header: string) => /^[\x21-\x3b\x3d\x3f-\x7e]+$/.test(v) && v.length + 2 + header.length <= 996;

/** RFC 5322 §3.6.4: inherit References, or the parent's single In-Reply-To when References is absent. */
export function replyReferences(original: MessageRow, parentId: string | null) {
  const raw = original.headers.filter(h => h.name.toLowerCase() === 'in-reply-to').map(h => h.value).join(' ');
  const previous = raw ? messageIdList(raw) : original.inReplyTo ? [original.inReplyTo] : [];
  const ancestors = original.references.length ? original.references : previous.length === 1 ? previous : [];
  return [...ancestors.filter(id => id !== parentId && wireId(id, 'References')), ...(parentId ? [parentId] : [])];
}

/** Preserve the immediate parent first, then the root and newest ancestors that fit on the SES header line. */
export function referencesHeader(ids: string[]) {
  const max = 996 - 'References'.length;
  const unique = [...new Set(ids.filter(id => wireId(id, 'References')))].map(value => `<${value}>`);
  if (unique.join(' ').length <= max) return unique.join(' ');
  const root = unique[0]!, kept = [unique.at(-1)!];
  if (root.length + 1 + kept[0]!.length > max) return kept[0]!;
  let length = root.length + 1 + kept[0]!.length;
  for (const ancestor of unique.slice(1, -1).reverse()) if (length + 1 + ancestor.length <= max) { kept.unshift(ancestor); length += 1 + ancestor.length; }
  return [root, ...kept].join(' ');
}

export type OutgoingMessage = {
  /** Set only by the credential-fenced internal protocol submission route. `stored` false: the inbox has no room for
   *  the Sent copy, so the message is sent without one (no membership, no stored files, nothing charged to the inbox). */
  protocolArchive?:{mid:string;key:string;bucket:string;bytes:number;mime:ReturnType<typeof mimeIndex>;clientId:string|null;stored:boolean};
  /** A signed or encrypted submission, sent as these bytes (protocol-submit.ts sealedPassthrough). */
  mime?: string;
  mailbox: MailboxRow; actor: Actor; scope: Scope; from: string; to: string[]; cc: string[]; bcc: string[]; replyTo: string[];
  subject: string; text?: string; html?: string; attachments: ResolvedAttachment[];
  fromName?: string; region?: string; tracking?: boolean; screen?: boolean;
  threadId?: string; inReplyTo: string | null; references: string[]; autoSubmitted?: 'auto-generated' | 'auto-replied'; headers: { name: string; value: string }[];
  /**
   * The workspace itself is sending (store.ts replyOnlyInbox): an owner, admin or unrestricted manage key, or the
   * workspace's own forwarding. Only then may a persistent inbox start a thread or write to someone who never wrote to
   * it. Unset, the default, an inbox only replies to its authors: every caller acting for an inbox key, a key limited
   * to addresses, an MCP approval or an agent leaves it unset.
   */
  asWorkspace?: boolean;
  /** Nightmail-authored mail carrying a single-use capability (fwd_…). Every workspace-visible copy withholds it; only the sent message has it. */
  sealed?: boolean;
  /** replyToInboundThread only: the received message this answers, for a built-in domain's reply to its sender. */
  answering?: string;
  /** Set false when the caller already owns sender selection (sendEmail with replyAddressId via sendThrough). */
  resolveSender?: boolean;
  /** True only for forwarded copies sent by sendForward: governed by FORWARDS_PER_HOUR and forward loop guards, not mailbox per-recipient / per-thread reply-loop limits. Never set from public API inputs. */
  forwardedCopy?: boolean;
  /** The classifier's verdicts on this message, asked before the caller's transaction (prescreenMailboxSend /
   *  prescreenDomainSend). Without them under send locks, queueMailboxEmail holds the message unscreened instead of
   *  issuing a live classifier fetch inside the transaction. */
  prescreen?: Prescreen;
};
/** Withholds single-use capabilities (a forward confirmation; a sign-in link, signups.ts signinLinkUrl) from stored, workspace-visible copies of sealed mail. */
const SEALED = capabilityPattern(FORWARD_CONFIRM_TOKEN, SIGNIN_LINK_TOKEN);
export const sealCapabilities = (value: string) => value.replace(SEALED, '[link withheld: only the recipient can use it]');

/** Enforces the loop guards. There is no hourly or daily cap per address: the send admission applies the workspace's
 * limits. Caller holds the mailbox row lock. */
async function enforceLimits(tx: DbExecutor, message: OutgoingMessage) {
  const limits = sendLimitsFor(message.mailbox), stored = message.mailbox.sendLimits;
  // A deprecated cap set to 0 was the documented way to turn an address's sending off, and still is. A mail-client
  // submission never read perDay (a persistent inbox without send.enabled stores 0 there).
  if (stored.perHour === 0 || (stored.perDay === 0 && !message.protocolArchive))
    throw new ApiError(403, 'MAILBOX_SEND_DISABLED', 'Sending is off for this address: its sendLimits.perHour or perDay is 0. Set it to any other number to turn sending on.');
  // Forwarded copies are governed by FORWARDS_PER_HOUR and forward loop protections, not mailbox reply-loop guards.
  if (message.forwardedCopy) return;
  const recipients = [...message.to, ...message.cc, ...message.bcc];
  // Counted here, per recipient: an address without a cap can send thousands an hour, so no list of them leaves the database.
  // Forwarded copies (recorded in mail_forward_once) do not consume the mailbox's own reply-loop budget.
  const { rows: [counts] } = await tx.execute<{ thread: number; recent: Record<string, number> }>(sql`SELECT
    (SELECT count(*)::int FROM mail_messages m WHERE m.direction='outbound' AND m.sender_mailbox_id=${message.mailbox.id} AND m.thread_id=${message.threadId??null} AND m.created_at>now()-interval '10 minutes'
      AND NOT EXISTS (SELECT 1 FROM mail_forward_once f WHERE f.email_id=m.sending_email_id AND f.workspace_id=m.workspace_id)) AS thread,
    (SELECT coalesce(jsonb_object_agg(address,sent),'{}') FROM (SELECT r.address,count(*)::int AS sent FROM mail_messages m
      CROSS JOIN LATERAL (SELECT DISTINCT lower(e->>'address') AS address FROM jsonb_array_elements(m."to"||m.cc||m.bcc) e) r
      WHERE m.sender_mailbox_id=${message.mailbox.id} AND m.direction='outbound' AND m.created_at>now()-interval '1 hour'
        AND NOT EXISTS (SELECT 1 FROM mail_forward_once f WHERE f.email_id=m.sending_email_id AND f.workspace_id=m.workspace_id)
        AND r.address=ANY(${sql.param([...new Set(recipients.map(r=>r.toLowerCase()))])}::text[]) GROUP BY r.address) s) AS recent`);
  for (const recipient of recipients) {
    const sent = counts!.recent[recipient.toLowerCase()] ?? 0;
    if (sent >= limits.perRecipientPerHour) throw new ApiError(429, 'RECIPIENT_SEND_LIMIT', `This mailbox already sent ${sent} messages to ${recipient} in the last hour. This guards against reply loops.`, undefined, true);
  }
  if (message.threadId && counts!.thread >= limits.perThreadPer10Minutes) throw new ApiError(429, 'THREAD_LOOP_SUSPECTED', `This mailbox sent ${counts!.thread} messages in this conversation in the last 10 minutes. Wait before replying again.`, undefined, true);
}

/** A message's recipients in SES-sized parts of 50: To, then Cc, then Bcc. */
export function envelopeParts(message: Pick<OutgoingMessage,'to'|'cc'|'bcc'>) {
  const all=[...message.to.map(a=>['to',a] as const),...message.cc.map(a=>['cc',a] as const),...message.bcc.map(a=>['bcc',a] as const)],parts=[];
  for(let i=0;i<all.length;i+=50){const part=all.slice(i,i+50),of=(k:string)=>part.filter(([kind])=>kind===k).map(([,a])=>a);parts.push({to:of('to'),cc:of('cc'),bcc:of('bcc')});}
  return parts;
}
/** On a pinned shared domain the pool owns the archive in ingress, while the immutable domain
 * binding names the connection and region for send admission. Neither is chosen by the address. */
export const pinnedMailboxPlacement = (runtime: Runtime, workspace: string, domain: SQL | string, ingress: SQL | string) => sql`
  SELECT dc.name,b.connection_id,b.region,p.inbound_bucket FROM operation_domains o
    JOIN domain_claims dc USING(workspace_id,name)
    LEFT JOIN domain_sending_bindings b ON b.workspace_id=o.workspace_id AND b.domain_id=o.id AND b.connection_id=dc.connection_id AND b.region=o.region
    LEFT JOIN regional_connections pc ON pc.id=b.connection_id AND pc.workspace_id=b.workspace_id AND pc.region=b.region AND pc.kind='shared' AND ${connectionReady()}
    LEFT JOIN provider_pool_regions p ON p.aws_account_id=pc.aws_account_id AND p.region=${ingress} AND ${poolReceives()}
      AND p.region=${runtime.config.mxInbound?.region ?? null}::text
    WHERE o.id=${domain} AND o.workspace_id=${workspace} AND dc.mx_host IS NOT NULL AND dc.claim_scope<>'account'`;

/**
 * The name an email Nightmail writes for a workspace goes out under (a forward's confirmation request, and reply
 * forwarding's test, notice and confirmation): never a bare address, which reads as spam. The mailbox's own name when
 * the email is from that mailbox's own address, else the workspace's as the product shows it (shownName), else the
 * address's domain: the first a mail header takes as it is (displayNameAllowed, as every send checks it), so an odd name
 * falls back and never fails the send.
 */
export async function automatedFromName(tx: DbExecutor, w: string, box: { address: string; displayName: string | null }, from = box.address) {
  const { shownName } = await wrapModuleLoad(() => import('../auth/customer-notices.js'));
  const workspace = (await tx.execute<{ name: string | null }>(sql`SELECT name FROM workspaces WHERE id=${w}`)).rows[0]?.name ?? '';
  // Cut by code point (never half a surrogate pair), and within a sender name's 200 characters.
  const own = box.address.toLowerCase() === from.toLowerCase() ? [...box.displayName?.trim() ?? ''].slice(0, 80).join('') : '';
  return [own, shownName(workspace), from.split('@')[1]!.slice(0, 200)].find(name => name && !name.includes('"') && displayNameAllowed(name))!;
}

/** EPHEMERAL_REPLY_ONLY: an expiring inbox never starts a thread; a persistent one does only for the workspace itself. */
export const replyOnlyRefusal = (box: { expiresAt: string | null; deleteAfter: string | null }) => new ApiError(422, 'EPHEMERAL_REPLY_ONLY', permanentMailbox(box)
  ? 'This credential can only reply from this inbox. A workspace owner or admin, or an unrestricted manage key, can start a thread from it.' : 'An ephemeral inbox cannot start a thread.');
/** The mailbox row a send goes from, and the authors in its thread among the recipients (a reply's exemption). Read under
 *  the mailbox lock by sendFromMailbox, and without it by prescreenMailboxSend. */
const mailboxForSend = (db: DbExecutor, message: OutgoingMessage, recipients: string[]) => db.select({box:mailboxes,replyAuthors:message.threadId ? sql<string[]>`ARRAY(
    SELECT DISTINCT m.from_address FROM mailbox_messages l JOIN mail_messages m ON m.id=l.message_id AND m.workspace_id=l.workspace_id
    WHERE l.workspace_id=${message.scope.workspaceId} AND l.mailbox_id=${message.mailbox.id} AND l.thread_id=${message.threadId}
      AND l.direction='inbound' AND (mailboxes.kind<>'inbox' OR l.reply_author_verified) AND l.held_reason IS NULL AND NOT m.spam AND NOT ('unverified'=ANY(l.labels))
      AND m.from_address=ANY(${sql.param(recipients.map(r=>r.toLowerCase()))}::text[]))` : sql<null>`NULL`
  }).from(mailboxes).where(eq(mailboxes.id, message.mailbox.id));
/** What sendFromMailbox queues for `message` from its mailbox row `current`: the mailbox domain's placement, the headers
 *  and sender name, and one queueMailboxEmail request for each part of the envelope. */
async function mailboxRequests(runtime: Runtime, db: DbExecutor, message: OutgoingMessage, current: MailboxRow, lifecycle: 'ephemeral' | 'kept' | 'default') {
  const hostedSentBucket=hostedMailBucket(runtime,lifecycle);
  const bucket=runtime.config.multiTenant ? sql`(SELECT CASE c.kind WHEN 'shared' THEN ${hostedSentBucket ? sql`${hostedSentBucket}::text` : sql`p.inbound_bucket`} ELSE r.bucket END FROM provider_connections c
      LEFT JOIN provider_pool_regions p ON p.region=c.region AND p.aws_account_id=c.aws_account_id
      LEFT JOIN mailbox_regions r ON r.region=c.region AND r.workspace_id=c.workspace_id AND r.account_id=c.aws_account_id
      WHERE c.workspace_id=d.workspace_id AND c.region=d.region AND ${connectionReady(sql`c`)})` : sql`(SELECT r.bucket FROM mailbox_regions r WHERE r.region=d.region AND r.workspace_id=d.workspace_id)`;
  const hosted=runtime.config.multiTenant;
  const sendRegion=hosted ? sql`coalesce(pin.region,d.region)` : sql`d.region`;
  const archive=hosted ? sql`CASE WHEN pin.name IS NULL THEN ${bucket} WHEN pin.inbound_bucket IS NOT NULL THEN coalesce(${hostedSentBucket}::text,pin.inbound_bucket) END` : bucket;
  const domain=(await db.execute<{id:string;region:string;send_region:string;bucket:string|null}>(sql`SELECT d.id,d.region,
    ${sendRegion} AS send_region,${archive} AS bucket
    FROM mailbox_domains d ${hosted ? sql`LEFT JOIN LATERAL (${pinnedMailboxPlacement(runtime,message.scope.workspaceId,sql`d.domain_id`,sql`d.region`)}) pin ON true` : sql``}
    WHERE d.id=${current.domainId} AND d.workspace_id=${message.scope.workspaceId}`)).rows[0];
  const sendingIds=message.attachments.map(f=>f.id);
  const references = referencesHeader(message.references);
  const headers = [
    ...(message.inReplyTo ? [{ Name: 'In-Reply-To', Value: `<${message.inReplyTo}>` }] : []),
    ...(references ? [{ Name: 'References', Value: references }] : []),
    ...(message.autoSubmitted ? [{ Name: 'Auto-Submitted', Value: message.autoSubmitted }] : []),
    ...message.headers.map(header => ({ Name: header.name, Value: header.value })),
  ];
  const fromName = message.fromName ?? current.displayName;
  const requests: MailboxSendRequest[] = envelopeParts(message).map(part => ({ ...(message.answering ? { builtinReply: { messageId: message.answering, mailboxId: current.id } } : {}),protocolEnvelope:!!message.protocolArchive,from: message.from, fromName: fromName ?? undefined, ...part, replyTo: message.replyTo, region: regionalSending(runtime)?message.region:domain?.send_region, subject: message.subject, html: message.html, text: message.text, mime: message.mime, attachments: sendingIds, headers, tracking: message.tracking, screen: message.screen, sealed: message.sealed }));
  return { domain, headers, fromName, requests };
}
/** The lifecycle of what a mailbox sends: an inbox's (expiring or kept), an address a mail app opens (kept: retention
 *  forever, migration 632, its Sent folder has bodies), or any other address's. */
const sentLifecycle = (current: MailboxRow) => current.kind==='inbox'?(current.expiresAt?'ephemeral' as const:'kept' as const):current.retentionMode==='forever'&&permanentMailbox(current)?'kept' as const:'default' as const;
/** Whether a mailbox send is screened at accept (queueMailboxEmail's own test), so is worth a prescreen. */
export async function screensMailboxSend(runtime: Runtime, screen?: boolean) {
  const [{ mayScreenAtAccept }, { loadRuntimeOverrides }, { isSimulatedSes }] = await wrapModuleLoad(() => Promise.all([import('../sending/front-door.js'), import('../operator/overrides.js'), import('../core/ses.js')]));
  if (!isSimulatedSes(runtime)) await loadRuntimeOverrides(runtime);
  return mayScreenAtAccept(runtime, [{ kind: 'transactional', screen: !!screen }]);
}
/**
 * sendFromMailbox's classifier verdicts, asked before the caller's transaction so the classifier's HTTP call never runs
 * under its locks (the mailbox row, the workspace's send scope, an inbox's state) or holds its connection. It builds
 * each message as sendFromMailbox will, from the mailbox as it reads now, without a lock, and asks the classifier what
 * queueMailboxEmail would. The transaction takes a verdict only for exactly the content it queues (its verdict key): what
 * changed meanwhile, or got no answer, is held unscreened for screenHeldMail, never sent unscreened. Undefined when
 * nothing would be screened or this check failed: when screening applies under send locks, queueMailboxEmail then holds
 * the message unscreened for screenHeldMail rather than issuing a classifier fetch inside the transaction.
 */
export async function prescreenMailboxSend(runtime: Runtime, message: OutgoingMessage): Promise<Prescreen | undefined> {
  if (!await screensMailboxSend(runtime, message.screen)) return undefined;
  const { queueMailboxEmail } = await wrapModuleLoad(() => import('../sending/front-door.js'));
  try {
    const recipients = [...message.to, ...message.cc, ...message.bcc];
    const [read] = await mailboxForSend(runtime.db, message, recipients);
    if (!read) return undefined;
    const { requests } = await mailboxRequests(runtime, runtime.db, message, read.box, sentLifecycle(read.box));
    const prescreen: Prescreen = { verdicts: new Map(), collect: true };
    // Its own copy of the actor: a pass that queues nothing records no dispatch account on it.
    const senderId = message.resolveSender === false ? message.actor.senderId : await resolveDomainSender(runtime, runtime.db, message.actor, message.from);
    for (const request of requests) await queueMailboxEmail(runtime, runtime.db, 'none', { ...message.actor, ...(senderId ? { senderId } : {}) }, request, read.replyAuthors, prescreen);
    return { verdicts: prescreen.verdicts };
  } catch {
    return undefined;
  }
}
/** Queues an email from a mailbox through the sending pipeline and stores it in the conversation. Runs inside the caller's transaction. */
export async function sendFromMailbox(runtime: Runtime, tx: DbExecutor, message: OutgoingMessage) {
  const recipients = [...message.to, ...message.cc, ...message.bcc];
  if (!recipients.length) throw new ApiError(422, 'RECIPIENT_REQUIRED', 'Add at least one recipient.', 'to');
  // A mail app's envelope takes up to 100 (protocol-submit.ts SMTP_RECIPIENTS); it goes out in messages of 50 below.
  const most = message.protocolArchive ? 100 : 50;
  if (recipients.length > most) throw new ApiError(422, 'TOO_MANY_RECIPIENTS', `At most ${most} recipients across to, cc and bcc.`, 'to');
  // Only a reply to an existing thread can carry this internal exemption. Snapshot its
  // actual inbound authors, not Reply-To, copied recipients, or a caller's threading headers.
  const [locked] = await mailboxForSend(tx, message, recipients).for('no key update');
  const current = locked?.box;
  if (!current) throw new ApiError(404, 'NOT_FOUND', 'Mailbox was not found.');
  message = { ...message, mailbox: current };
  if (current.expiresAt && Date.parse(current.expiresAt) <= Date.now()) throw new ApiError(409, 'MAILBOX_EXPIRED', 'This temporary mailbox is no longer accepting new sends.');
  // Decided on the row locked here, never the caller's earlier read: an inbox that ended or changed since stays refused.
  if(current.kind==='inbox'&&!message.protocolArchive){
    const replyOnly=replyOnlyInbox(current,message.asWorkspace===true);
    if(replyOnly&&!message.threadId)throw replyOnlyRefusal(current);
    if(!current.sendLimits.perDay)throw new ApiError(403,'EPHEMERAL_SEND_DISABLED','Replies are off for this inbox: it was created without send: {"enabled": true}, and sandbox inboxes never send. Reply from an address or inbox that sends, or create one with send enabled.');
    if(replyOnly&&!recipients.every(r=>locked.replyAuthors?.includes(r.toLowerCase())))throw new ApiError(403,'RECIPIENT_NOT_ALLOWED','Replies may go only to authors in this inbox and thread.');
  }
  await enforceLimits(tx, message);
  // Shared-pool archives follow the hosted mail store; inbox archives use R2 whenever it is bound. An address a mail app
  // opens (retention forever, migration 632) keeps its sent mail as a persistent inbox does: its Sent folder has bodies.
  const lifecycle=sentLifecycle(current);
  const archived=lifecycle!=='default';
  const { queueMailboxEmail } = await wrapModuleLoad(() => import('../sending/front-door.js'));
  const held = await lockSendScope(tx, message.scope.workspaceId);
  const { domain, headers, fromName, requests } = await mailboxRequests(runtime, tx, message, current, lifecycle);
  const senderId = message.resolveSender === false ? message.actor.senderId : await resolveDomainSender(runtime, tx, message.actor, message.from);
  const sendActor: Actor = senderId && !message.actor.senderId ? { ...message.actor, senderId } : message.actor;
  const messageRowId = message.protocolArchive?.mid??id('msg');
  // The send admission decision first, under the send locks held here: a refused sender is answered before the
  // mailbox domain's own setup. Nothing it wrote survives a later refusal: the transaction rolls back. SES takes 50
  // recipients a message, so a larger envelope goes as several emails, To and Cc first: up to 50 of them see each other
  // in the headers SES writes. The mailbox message follows the first email's delivery.
  const emailIds:string[]=[];
  for (const request of requests) emailIds.push((await queueMailboxEmail(runtime, tx, held, sendActor, request, locked.replyAuthors, message.prescreen)).emailId);
  if (sendActor !== message.actor) {
    if (sendActor.dispatchAccount) message.actor.dispatchAccount = sendActor.dispatchAccount;
    if (sendActor.dispatchTargets) message.actor.dispatchTargets = sendActor.dispatchTargets;
  }
  const emailId=emailIds[0]!;
  const stored=message.protocolArchive?.stored??true;
  if (!domain?.bucket) throw new ApiError(409, 'MAILBOX_DOMAIN_NOT_READY', 'The mailbox domain has no receiving setup; enable it again.');
  if (!regionalSending(runtime) && message.region && domain.send_region !== message.region) throw new ApiError(422, 'MAILBOX_REGION_MISMATCH', 'Tracked mail must use the mailbox region.', 'region');
  const files=!stored?[]:await Promise.all(message.attachments.map(async(file,index)=>{
    const attachmentId=`matt_${(await digest(`${messageRowId}:${index}`)).slice(0,32)}`;
    return {id:attachmentId,...message.scope,messageId:messageRowId,filename:file.filename,contentType:file.contentType,sizeBytes:file.size,contentId:file.contentId,disposition:file.disposition as 'inline'|'attachment',sha256:file.checksum,sourceId:file.id,bucket:domain.bucket!,storageKey:sentMailKey(message.scope.workspaceId,domain.bucket!,lifecycle==='ephemeral'?current.id:null,messageRowId,attachmentId)};
  }));
  const now = new Date().toISOString();
  let threadId = message.threadId;
  if (!threadId) { threadId = rowId('thr'); await tx.insert(mailThreads).values({ id: threadId, ...message.scope, subject: normalizeSubject(message.subject).slice(0, 998), messageCount: 0, lastMessageAt: now }); }
  await tx.update(mailThreads).set({ messageCount: sql`${mailThreads.messageCount} + 1`, lastMessageAt: sql`greatest(${mailThreads.lastMessageAt}, ${now}::timestamptz)` }).where(eq(mailThreads.id, threadId));
  const address = (value: string): MailAddress => ({ name: null, address: value });
  const [row] = await tx.insert(mailMessages).values({
    lifecycle,rawBucket:!stored?null:message.protocolArchive?.bucket??(archived?domain.bucket:null),...(message.protocolArchive?{messageId:message.protocolArchive.clientId,...stored?{rawKey:message.protocolArchive.key,sizeBytes:message.protocolArchive.bytes,mime:message.protocolArchive.mime}:{}}:{}),
    id: messageRowId, ...message.scope, direction: 'outbound', threadId, region: domain.region, domainId: domain.id, sendingEmailId: emailId, senderMailboxId: message.mailbox.id,
    inReplyTo: message.inReplyTo, references: message.references, subject: message.subject, fromAddress: message.from, fromName,
    to: message.to.map(address), cc: message.cc.map(address), bcc: message.bcc.map(address), replyTo: message.replyTo.map(address), envelopeFrom: message.from, envelopeTo: recipients,
    sentAt: now, receivedAt: now, ...(() => { const seal = (v: string) => message.sealed ? sealCapabilities(v) : v; const text = message.text ?? (message.html ? htmlToPlain(message.html) : null); return { text: text === null ? null : seal(text), html: message.html ? seal(message.html) : null, snippet: seal(snippetOf(message.text, message.html)) }; })(),
    headers: headers.map(header => ({ name: header.Name, value: header.Value })), attachmentCount: files.length, status: 'queued', automated: !!message.autoSubmitted,
  }).returning();
  if(files.length){
    await tx.insert(mailAttachments).values(files);
    await tx.insert(attachmentLinks).values(files.map(f=>({...message.scope,attachmentId:f.sourceId,ownerType:'mailbox' as const,ownerId:f.id})));
  }
  if(stored)await attachToMailboxes(tx, message.scope, row!, [message.mailbox.id]);
  if(stored&&archived&&(!message.protocolArchive||files.length))await tx.execute(sql`INSERT INTO jobs(id,type,workspace_id,payload) VALUES(${'archive:'+messageRowId},'mail.archiveSent',${message.scope.workspaceId},jsonb_build_object('messageId',${messageRowId}::text))`);
  const queued = await recordEvents(tx, message.scope.workspaceId, [{ type: 'message.queued', mailboxId: message.mailbox.id, threadId, messageId: row!.id, data: { to: message.to, subject: message.subject, emailId } }]);
  return { message: row!, runnable: queued };
}

/**
 * Queues a workspace-authored message (a forward, relayed reply, or relay notice) directly from a verified sending
 * domain when no permanent sender mailbox exists on an own verified domain. Runs inside the caller's transaction through
 * the same send admission, content screening, suppression and billing path as sendFromMailbox, and records the outbound
 * mail_messages row without attaching it to a mailbox Sent folder.
 */
/** Enforces the same per-recipient-per-hour and per-thread-per-10-minute loop guards as enforceLimits for mailbox-less sends, keyed by workspace and From address. */
async function enforceDomainLimits(tx: DbExecutor, workspaceId: string, from: string, threadId: string | undefined, recipients: string[]) {
  const fromLower = from.trim().toLowerCase();
  // Serialize loop-guard counts per (workspace, from) before lockSendScope, matching sendFromMailbox's lock order.
  await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${'domain-send:' + workspaceId + ':' + fromLower}, 0))`);
  const { rows: [counts] } = await tx.execute<{ thread: number; recent: Record<string, number> }>(sql`SELECT
    (SELECT count(*)::int FROM mail_messages m WHERE m.workspace_id=${workspaceId} AND m.direction='outbound' AND m.sender_mailbox_id IS NULL AND lower(m.from_address)=${fromLower} AND m.thread_id=${threadId ?? null} AND m.received_at>now()-interval '10 minutes' AND m.created_at>now()-interval '10 minutes'
      AND NOT EXISTS (SELECT 1 FROM mail_forward_once f WHERE f.email_id=m.sending_email_id AND f.workspace_id=m.workspace_id)) AS thread,
    (SELECT coalesce(jsonb_object_agg(address,sent),'{}') FROM (SELECT r.address,count(*)::int AS sent FROM mail_messages m
      CROSS JOIN LATERAL (SELECT DISTINCT lower(e->>'address') AS address FROM jsonb_array_elements(m."to"||m.cc||m.bcc) e) r
      WHERE m.workspace_id=${workspaceId} AND m.direction='outbound' AND m.sender_mailbox_id IS NULL AND lower(m.from_address)=${fromLower} AND m.received_at>now()-interval '1 hour' AND m.created_at>now()-interval '1 hour'
        AND NOT EXISTS (SELECT 1 FROM mail_forward_once f WHERE f.email_id=m.sending_email_id AND f.workspace_id=m.workspace_id)
        AND r.address=ANY(${sql.param([...new Set(recipients.map(r => r.toLowerCase()))])}::text[]) GROUP BY r.address) s) AS recent`);
  for (const recipient of recipients) {
    const sent = counts!.recent[recipient.toLowerCase()] ?? 0;
    if (sent >= DEFAULT_SEND_LIMITS.perRecipientPerHour) throw new ApiError(429, 'RECIPIENT_SEND_LIMIT', `This address already sent ${sent} messages to ${recipient} in the last hour. This guards against reply loops.`, undefined, true);
  }
  if (threadId && counts!.thread >= DEFAULT_SEND_LIMITS.perThreadPer10Minutes) throw new ApiError(429, 'THREAD_LOOP_SUSPECTED', `This address sent ${counts!.thread} messages in this conversation in the last 10 minutes. Wait before replying again.`, undefined, true);
}

export type DomainOutgoingMessage = Omit<OutgoingMessage, 'mailbox' | 'protocolArchive' | 'answering'>;
async function domainRequests(runtime: Runtime, db: DbExecutor, message: DomainOutgoingMessage) {
  const host = message.from.slice(message.from.lastIndexOf('@') + 1).toLowerCase();
  const domainRegion = regionalSending(runtime) || message.region ? message.region
    : (await db.execute<{ region: string }>(runtime.config.multiTenant
      ? sql`SELECT d.region FROM operation_domains d JOIN domain_claims dc ON dc.workspace_id=d.workspace_id AND dc.name=d.name
          WHERE d.workspace_id=${message.scope.workspaceId} AND ${claimSends()} AND (d.name=${host} OR right(${host},length(d.name)+1)='.'||d.name)
          ORDER BY length(d.name) DESC, dc.sending_state<>'verified', d.created_at LIMIT 1`
      : sql`SELECT d.region FROM operation_domains d
          WHERE d.workspace_id=${message.scope.workspaceId} AND (d.name=${host} OR right(${host},length(d.name)+1)='.'||d.name)
          ORDER BY length(d.name) DESC, d.created_at LIMIT 1`)).rows[0]?.region;
  const sendingIds = message.attachments.map(f => f.id);
  const references = referencesHeader(message.references);
  const headers = [
    ...(message.inReplyTo ? [{ Name: 'In-Reply-To', Value: `<${message.inReplyTo}>` }] : []),
    ...(references ? [{ Name: 'References', Value: references }] : []),
    ...(message.autoSubmitted ? [{ Name: 'Auto-Submitted', Value: message.autoSubmitted }] : []),
    ...message.headers.map(header => ({ Name: header.name, Value: header.value })),
  ];
  const fromName = message.fromName ?? null;
  const requests: MailboxSendRequest[] = envelopeParts(message).map(part => ({
    protocolEnvelope: false, from: message.from, fromName: fromName ?? undefined, ...part, replyTo: message.replyTo,
    region: regionalSending(runtime) ? message.region : domainRegion, subject: message.subject, html: message.html, text: message.text,
    mime: message.mime, attachments: sendingIds, headers, tracking: message.tracking, screen: message.screen, sealed: message.sealed,
  }));
  return { domainRegion, headers, fromName, requests };
}
/** sendFromDomain's classifier verdicts, asked before the caller's transaction so JevF never runs under DB locks. */
export async function prescreenDomainSend(runtime: Runtime, message: DomainOutgoingMessage): Promise<Prescreen | undefined> {
  if (!await screensMailboxSend(runtime, message.screen)) return undefined;
  const { queueMailboxEmail } = await wrapModuleLoad(() => import('../sending/front-door.js'));
  try {
    const { requests } = await domainRequests(runtime, runtime.db, message);
    const prescreen: Prescreen = { verdicts: new Map(), collect: true };
    const senderId = message.resolveSender === false ? message.actor.senderId : await resolveDomainSender(runtime, runtime.db, message.actor, message.from);
    for (const request of requests) await queueMailboxEmail(runtime, runtime.db, 'none', { ...message.actor, ...(senderId ? { senderId } : {}) }, request, null, prescreen);
    return { verdicts: prescreen.verdicts };
  } catch {
    return undefined;
  }
}
export async function sendFromDomain(runtime: Runtime, tx: DbExecutor, message: DomainOutgoingMessage) {
  const recipients = [...message.to, ...message.cc, ...message.bcc];
  if (!recipients.length) throw new ApiError(422, 'RECIPIENT_REQUIRED', 'Add at least one recipient.', 'to');
  if (recipients.length > 50) throw new ApiError(422, 'TOO_MANY_RECIPIENTS', 'At most 50 recipients across to, cc and bcc.', 'to');
  if (!message.forwardedCopy) await enforceDomainLimits(tx, message.scope.workspaceId, message.from, message.threadId, recipients);
  const { domainRegion, headers, fromName, requests } = await domainRequests(runtime, tx, message);
  const { queueMailboxEmail } = await wrapModuleLoad(() => import('../sending/front-door.js'));
  const held = await lockSendScope(tx, message.scope.workspaceId);
  const senderId = message.resolveSender === false ? message.actor.senderId : await resolveDomainSender(runtime, tx, message.actor, message.from);
  const sendActor: Actor = senderId && !message.actor.senderId ? { ...message.actor, senderId } : message.actor;
  const emailIds: string[] = [];
  let resolvedRegion = domainRegion;
  for (const request of requests) {
    const queued = await queueMailboxEmail(runtime, tx, held, sendActor, request, null, message.prescreen);
    emailIds.push(queued.emailId);
    resolvedRegion ??= queued.snapshot.region;
  }
  if (sendActor !== message.actor) {
    if (sendActor.dispatchAccount) message.actor.dispatchAccount = sendActor.dispatchAccount;
    if (sendActor.dispatchTargets) message.actor.dispatchTargets = sendActor.dispatchTargets;
  }
  const emailId = emailIds[0]!;
  const now = new Date().toISOString();
  let threadId = message.threadId;
  if (!threadId) { threadId = rowId('thr'); await tx.insert(mailThreads).values({ id: threadId, ...message.scope, subject: normalizeSubject(message.subject).slice(0, 998), messageCount: 0, lastMessageAt: now }); }
  await tx.update(mailThreads).set({ messageCount: sql`${mailThreads.messageCount} + 1`, lastMessageAt: sql`greatest(${mailThreads.lastMessageAt}, ${now}::timestamptz)` }).where(eq(mailThreads.id, threadId));
  const address = (value: string): MailAddress => ({ name: null, address: value });
  const [row] = await tx.insert(mailMessages).values({
    lifecycle: 'default', rawBucket: null,
    id: id('msg'), ...message.scope, direction: 'outbound', threadId, region: resolvedRegion ?? null, domainId: null, sendingEmailId: emailId, senderMailboxId: null,
    inReplyTo: message.inReplyTo, references: message.references, subject: message.subject, fromAddress: message.from, fromName,
    to: message.to.map(address), cc: message.cc.map(address), bcc: message.bcc.map(address), replyTo: message.replyTo.map(address), envelopeFrom: message.from, envelopeTo: recipients,
    sentAt: now, receivedAt: now, ...(() => { const seal = (v: string) => message.sealed ? sealCapabilities(v) : v; const text = message.text ?? (message.html ? htmlToPlain(message.html) : null); return { text: text === null ? null : seal(text), html: message.html ? seal(message.html) : null, snippet: seal(snippetOf(message.text, message.html)) }; })(),
    headers: headers.map(header => ({ name: header.Name, value: header.Value })), attachmentCount: message.attachments.length, status: 'queued', automated: !!message.autoSubmitted,
  }).returning();
  return { message: row!, runnable: 0 };
}

/** Any From on a domain (or parent domain) registered in the sending region. SES enforces the final verification. */
export async function assertRegisteredSender(db: DbExecutor, scope: Scope, region: string, from: string, field = 'from') {
  const host = from.split('@')[1]!.toLowerCase();
  const names = host.split('.').map((_, index, parts) => parts.slice(index).join('.')).filter(name => name.includes('.'));
  const [registered] = await db.select({ name: domains.name }).from(domains).where(and(eq(domains.workspaceId, scope.workspaceId), eq(domains.region, region), inArray(domains.name, names))).limit(1);
  if (!registered) throw new ApiError(422, 'SENDER_DOMAIN_NOT_REGISTERED', `Add ${host} or a parent domain to ${productName} in ${region} before sending from it.`, field);
}

/** Explicit bridge only: an ordinary send from the same address must not become readable by a mailbox key. */
export async function trackedAttachments(runtime:Runtime,actor:Actor,mailboxId:string,input:SendRequest){
  const [mailbox]=await runtime.db.select().from(mailboxes).where(and(eq(mailboxes.id,mailboxId),eq(mailboxes.workspaceId,actor.workspaceId)));
  if(!mailbox)throw new ApiError(404,'NOT_FOUND','Receivable address was not found.');
  return resolveAttachments(runtime,mailbox,input.attachments.map(id=>({id})),input.from);
}
/** A tracked send's message from its address (sendEmail with replyAddressId), the receiving domain held (`lock`) as the
 *  send reads it, or read without a lock for its prescreen. */
async function trackedMessage(runtime: Runtime, tx: DbExecutor, actor: Actor, mailboxId: string, input: SendRequest, field: 'replyAddressId' | 'replyMailboxId', files: ResolvedAttachment[], lock: boolean): Promise<OutgoingMessage> {
  if (input.kind !== 'transactional' || input.template || !input.subject) throw new ApiError(422, 'MAILBOX_CONTENT_UNSUPPORTED', 'Use an explicit transactional subject and body for tracked sends.', field);
  const scope = { workspaceId: actor.workspaceId };
  // The address's own host must route (a domain receives on each of its hosts separately), and hosted, its claim may receive.
  const receiving = runtime.config.multiTenant ? sql<boolean>`${mailboxDomains.status}='active' AND EXISTS (SELECT 1 FROM operation_domains d JOIN domain_claims dc ON dc.name=d.name AND dc.workspace_id=d.workspace_id WHERE d.id=${mailboxDomains.domainId} AND d.workspace_id=${mailboxDomains.workspaceId} AND ${claimReceives()})` : sql<boolean>`${mailboxDomains.status}='active'`;
  const read = tx.select({ mailbox: mailboxes, receiving, region: mailboxDomains.region }).from(mailboxes).innerJoin(mailboxDomains, eq(mailboxDomains.id, mailboxes.domainId)).where(and(eq(mailboxes.workspaceId, scope.workspaceId), eq(mailboxes.id, mailboxId)));
  const [target] = await (lock ? read.for('share', { of: mailboxDomains }) : read);
  if (!target) throw new ApiError(404, 'NOT_FOUND', 'Receivable address was not found.');
  if (!target.receiving) throw new ApiError(409, 'MAILBOX_DOMAIN_NOT_READY', 'The receiving domain must be active before starting a tracked conversation.', field);
  const { mailbox } = target;
  const owned = new Set((await tx.select({ address: mailboxAddresses.address }).from(mailboxAddresses).where(eq(mailboxAddresses.mailboxId, mailbox.id))).map(row => row.address));
  // Reply-To must route back into this address so the conversation keeps tracking. From can be any registered sender.
  if (input.replyTo.some(address => !owned.has(address.toLowerCase()))) throw new ApiError(422, 'MAILBOX_ADDRESS_MISMATCH', 'Reply-To must belong to the selected receivable address.', field);
  // Hosted admission checks every From (including mailbox-owned addresses) against verified claims.
  if (!runtime.config.multiTenant && !owned.has(input.from.toLowerCase())) await assertRegisteredSender(tx, scope, target.region, input.from, 'from');
  const { inReplyTo, references, rest } = splitThreadingHeaders(input.headers ?? []);
  return {
    // sendEmail admits replyAddressId only with manage on all domains (sending/routes.ts): the workspace, unless an approval or an agent holds the key.
    asWorkspace: actor.permissions.includes('manage') && !actor.domains.length && actor.role !== 'member' && !actor.grantId && !actor.agentSetup,
    resolveSender: false,
    mailbox, actor, scope, from: input.from.toLowerCase(), fromName: input.fromName, to: Array.isArray(input.to) ? input.to : [input.to], cc: input.cc, bcc: input.bcc, replyTo: input.replyTo,
    region: input.region, tracking: input.tracking, screen: input.screen, subject: input.subject, text: input.text, html: input.html,
    attachments: files, inReplyTo, references, headers: rest,
  };
}
/** A tracked send's classifier verdicts, asked before its transaction (prescreenMailboxSend); undefined when they can't
 *  be, and the transaction then holds the message unscreened instead of calling the classifier under locks. */
export async function prescreenTrackedSend(runtime: Runtime, actor: Actor, mailboxId: string, input: SendRequest, field: 'replyAddressId' | 'replyMailboxId', files: ResolvedAttachment[]) {
  try { return await prescreenMailboxSend(runtime, await trackedMessage(runtime, runtime.db, actor, mailboxId, input, field, files, false)); } catch { return undefined; }
}
export async function queueTrackedMailboxSend(runtime: Runtime, tx: DbExecutor, actor: Actor, mailboxId: string, input: SendRequest, field: 'replyAddressId' | 'replyMailboxId',files:ResolvedAttachment[], prescreen?: Prescreen) {
  const { message, runnable } = await sendFromMailbox(runtime, tx, { ...await trackedMessage(runtime, tx, actor, mailboxId, input, field, files, true), prescreen });
  if (runnable) {actor.wakeJobs = Math.max(actor.wakeJobs ?? 0, runnable);actor.wakeJobPool='webhook';}
  // archived: the mailbox keeps its sent mail whole (a persistent inbox, an address a mail app opens), so the caller writes the Sent copy now.
  return { id: message.sendingEmailId!, status: 'queued' as const, simulated: isSimulatedSes(runtime), mailboxMessageId: message.id, threadId: message.threadId, archived: message.lifecycle !== 'default' };
}

/** Reply recipients: Reply-To (or From) of an inbound message; the original recipients of an outbound one. */
export function replyRecipients(original: MessageRow, ownAddresses: string[], replyAll: boolean) {
  const mine = new Set(ownAddresses);
  const list = (values: MailAddress[]) => values.map(value => value.address.toLowerCase()).filter(value => !mine.has(value));
  const to = original.direction === 'outbound' ? list(original.to) : list(original.replyTo.length ? original.replyTo : [{ name: original.fromName, address: original.fromAddress }]);
  const cc = replyAll ? [...new Set([...(original.direction === 'outbound' ? [] : list(original.to)), ...list(original.cc)])].filter(value => !to.includes(value)) : [];
  return { to: [...new Set(to)], cc: cc.filter(address => !to.includes(address)) };
}
export function assertReplyable(original: MessageRow, to: string[], allowAutomated: boolean) {
  if (allowAutomated) return;
  if (original.direction === 'inbound' && original.automated) throw new ApiError(409, 'REPLY_TO_AUTOMATED', 'The original message is automated (auto-reply, bounce or bulk mail). Replying risks a mail loop; set allowAutomated=true to send anyway.');
  const blocked = to.find(address => NO_REPLY.test(address));
  if (blocked) throw new ApiError(409, 'REPLY_TO_NO_REPLY', `${blocked} does not accept replies. Set allowAutomated=true to send anyway.`, 'to');
}
export const replySubject = (subject: string) => `Re: ${normalizeSubject(subject) || '(no subject)'}`.slice(0, 998);

/** Mailbox sync can lag provider acceptance. Never put a Nightmail ID on the wire or silently send an unthreaded follow-up. */
export async function replyParentId(db: DbExecutor, original: MessageRow) {
  if (original.messageId && wireId(original.messageId, 'In-Reply-To')) return original.messageId;
  // Inbound mail is allowed to omit Message-ID; never invent one that the recipient cannot match.
  if (original.direction !== 'outbound') return null;
  if (original.sendingEmailId) {
    const [sent] = await db.select({ providerId: emails.providerId, region: emails.region }).from(emails).where(and(eq(emails.id, original.sendingEmailId), eq(emails.workspaceId, original.workspaceId)));
    if (sent?.providerId) return sesMessageId(sent.providerId, sent.region);
  }
  throw new ApiError(409, 'REPLY_TARGET_NOT_ACCEPTED', 'The original outbound email has no provider Message-ID. Wait for acceptance or reply to an earlier received message.');
}

// Received HTML quoted into a reply is rebuilt from an allow-list (L7): parsed with parse5, only
// formatting elements and attributes survive, URLs keep safe schemes, and the result is
// re-serialized, so unclosed tags, event handlers and comments cannot reach the outgoing message.
const QUOTE_DROP = new Set(['script', 'style', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet', 'noscript', 'noembed', 'noframes', 'template', 'title', 'head', 'meta', 'link', 'base', 'svg', 'math', 'input', 'button', 'select', 'textarea', 'option', 'optgroup', 'datalist', 'audio', 'video', 'source', 'track', 'canvas', 'map', 'area', 'param', 'xmp', 'plaintext', 'dialog', 'portal']);
const QUOTE_KEEP = new Set(['a', 'abbr', 'address', 'article', 'b', 'bdi', 'bdo', 'big', 'blockquote', 'br', 'caption', 'center', 'cite', 'code', 'col', 'colgroup', 'dd', 'del', 'dfn', 'div', 'dl', 'dt', 'em', 'figcaption', 'figure', 'font', 'footer', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hr', 'i', 'img', 'ins', 'kbd', 'li', 'main', 'mark', 'nav', 'ol', 'p', 'pre', 'q', 's', 'samp', 'section', 'small', 'span', 'strike', 'strong', 'sub', 'sup', 'table', 'tbody', 'td', 'tfoot', 'th', 'thead', 'tr', 'tt', 'u', 'ul', 'var', 'wbr']);
const QUOTE_ATTRIBUTES = new Set(['align', 'valign', 'bgcolor', 'color', 'width', 'height', 'border', 'cellpadding', 'cellspacing', 'colspan', 'rowspan', 'dir', 'lang', 'title', 'alt', 'face', 'size', 'start', 'type', 'span', 'nowrap', 'style']);
const QUOTE_STYLE = /^(?:color|background-color|font(?:-family|-size|-style|-weight|-variant)?|text-(?:align|decoration|transform|indent)|line-height|letter-spacing|word-(?:spacing|break|wrap)|white-space|vertical-align|direction|(?:margin|padding)(?:-(?:top|right|bottom|left))?|border(?:-(?:top|right|bottom|left))?(?:-(?:width|style|color))?|border-(?:collapse|spacing|radius)|(?:max-|min-)?(?:width|height)|display|list-style-type|table-layout)$/;
function quoteStyle(value: string) {
  const kept = value.split(';').flatMap(declaration => {
    const at = declaration.indexOf(':'), property = declaration.slice(0, at).trim().toLowerCase(), candidate = declaration.slice(at + 1).trim();
    return at > 0 && QUOTE_STYLE.test(property) && candidate && !/[\\{}<>@]|\/\*|url\s*\(|expression|javascript|behavior|binding|image-set|var\s*\(/i.test(candidate) ? [`${property}:${candidate}`] : [];
  });
  return kept.length ? kept.join(';') : null;
}
function quoteUrl(value: string, image: boolean) {
  const url = value.replace(/[\x00-\x20\x7f]/g, '');
  return (image ? /^(?:https?:|cid:)/i : /^(?:https?:|mailto:|tel:|#)/i).test(url) ? value.trim() : null;
}
// N6: the HTML tree builder re-opens formatting elements and clones them, so a few KB of received
// HTML can grow by N x M nodes, and nesting makes its scope checks quadratic. Every quote is bounded
// before and during parsing; over any bound the caller quotes the escaped plain text instead.
const QUOTE_MAX_INPUT = 256 * 1024; // Characters of received HTML.
const QUOTE_MAX_ATTRIBUTES = 512 * 1024; // Attribute characters visited, cloned elements included.
class QuoteBudgetExceeded extends Error {}
const HTML_NS = 'http://www.w3.org/1999/xhtml';
function cleanAttributes(tag: string, attrs: QuoteElement['attrs'], spend: (n: number) => void) {
  return attrs.flatMap(({ name, value, prefix }) => {
    spend(name.length + value.length);
    if (prefix) return [];
    const attribute = name.toLowerCase();
    if ((tag === 'a' && attribute === 'href') || (tag === 'img' && attribute === 'src')) { const url = quoteUrl(value, tag === 'img'); return url ? [{ name: attribute, value: url }] : []; }
    if (!QUOTE_ATTRIBUTES.has(attribute)) return [];
    if (attribute === 'style') { const style = quoteStyle(value); return style ? [{ name: attribute, value: style }] : []; }
    return [{ name: attribute, value }];
  });
}
// Iterative and post-order, so any depth the parser produced costs no call stack. Children are
// cleaned before their parent splices unwrapped (html, body, form, unknown) elements into place.
function cleanQuoteNodes(root: QuoteParent, spend: (n: number) => void): void {
  const order: QuoteParent[] = [], stack = [{parent: root, depth: 0}];
  while (stack.length) {
    const {parent, depth} = stack.pop()!;
    // Formatting repair can move whole subtrees. Check the final tree before
    // unwrapping nodes or passing it to parse5's recursive serializer.
    if (depth > 256) throw new QuoteBudgetExceeded();
    order.push(parent);
    for (const node of parent.childNodes) if ('tagName' in node && node.namespaceURI === HTML_NS && !QUOTE_DROP.has(node.tagName.toLowerCase())) stack.push({parent:node, depth:depth+1});
  }
  for (let i = order.length - 1; i >= 0; i--) {
    const parent = order[i]!, next: QuoteNode[] = [];
    for (const node of parent.childNodes) {
      if (node.nodeName === '#text') { next.push(node); continue; }
      if (!('tagName' in node)) continue; // Comments (including Outlook conditional HTML) and doctypes.
      const tag = node.tagName.toLowerCase();
      if (QUOTE_DROP.has(tag) || node.namespaceURI !== HTML_NS) continue;
      if (!QUOTE_KEEP.has(tag)) { for (const child of node.childNodes) { child.parentNode = parent; next.push(child); } continue; }
      node.attrs = cleanAttributes(tag, node.attrs, spend);
      next.push(node);
    }
    parent.childNodes = next;
  }
}
type QuoteParent = DefaultTreeAdapterMap['parentNode'];
type QuoteNode = DefaultTreeAdapterMap['childNode'];
type QuoteElement = DefaultTreeAdapterMap['element'];
/** Allow-listed copy of received HTML for a reply quote, or null when it exceeds the quote bounds. */
export function safeForwardHtml(html: string): string | null {
  if (html.length > QUOTE_MAX_INPUT) return null;
  const fragment = boundedHtmlFragment(html);
  if (!fragment) return null;
  let attributes = 0;
  try {
    cleanQuoteNodes(fragment, n => { attributes += n; if (attributes > QUOTE_MAX_ATTRIBUTES) throw new QuoteBudgetExceeded(); });
    return serialize(fragment);
  } catch (error) {
    if (error instanceof QuoteBudgetExceeded) return null;
    throw error;
  }
}

/** Copies delivery status and the SES Message-ID from the sending pipeline onto outbound mailbox messages and emits events. Every minute. */
export async function syncOutboundMessages(runtime: Runtime, limit = 500) {
  const result=await runtime.db.execute<{n:number;queued:number;scanned:number}>(sql`WITH dirty AS (DELETE FROM mail_outbound_sync WHERE id IN (SELECT id FROM mail_outbound_sync ORDER BY due,id LIMIT ${limit} FOR UPDATE SKIP LOCKED) RETURNING id), batch AS MATERIALIZED (
    SELECT m.id,m.status AS previous,e.status,e.provider_id,e.error_code,e.suppression_reason,e.region FROM mail_messages m JOIN sending_emails e ON e.id=m.sending_email_id AND e.workspace_id=m.workspace_id
    JOIN dirty ON dirty.id=m.id WHERE m.direction='outbound' AND m.status IN ('queued','attempting','accepted','sent','delayed','acceptance_unknown') AND (e.status<>m.status OR (e.provider_id IS NOT NULL AND m.message_id IS NULL)) ORDER BY m.id FOR UPDATE OF m
  ), changed AS (UPDATE mail_messages m SET status=b.status,error_code=b.error_code,suppression_reason=b.suppression_reason,message_id=coalesce(m.message_id,b.provider_id||'@'||CASE b.region WHEN 'us-east-1' THEN 'email' ELSE b.region END||'.amazonses.com'),ses_message_id=coalesce(m.ses_message_id,b.provider_id),updated_at=now() FROM batch b WHERE m.id=b.id RETURNING m.*,b.previous
  ), ids AS (INSERT INTO mail_message_ids(workspace_id,message_id,mail_message_id,thread_id) SELECT workspace_id,message_id,id,thread_id FROM changed WHERE message_id IS NOT NULL ON CONFLICT DO NOTHING
  ), updates AS (SELECT c.*,e.type,e.ord FROM changed c CROSS JOIN LATERAL (VALUES
    (CASE WHEN previous IN ('queued','attempting','acceptance_unknown') AND status IN ('delivered','bounced','complained') THEN 'message.sent' END,1),
    (CASE WHEN status IN ('accepted','sent') THEN 'message.sent' WHEN status IN ('delivered','bounced','complained','delayed') THEN 'message.'||status WHEN status IN ('rejected','rendering_failed','suppressed','canceled') THEN 'message.failed' END,2)) e(type,ord)
    WHERE c.sender_mailbox_id IS NOT NULL AND c.status<>c.previous AND e.type IS NOT NULL
  ), ${mailboxEventCtes(sql`SELECT workspace_id,type,sender_mailbox_id AS mailbox_id,thread_id,id AS message_id,row_number() OVER(ORDER BY id,ord) AS ord,jsonb_strip_nulls(jsonb_build_object('subject',subject,'status',CASE WHEN ord=2 THEN status END,'errorCode',CASE WHEN ord=2 THEN error_code END,'suppressionReason',CASE WHEN ord=2 THEN suppression_reason END)) AS data FROM updates`)}
  , continuation AS (INSERT INTO jobs(id,workspace_id,type,payload) SELECT 'sync:'||gen_random_uuid(),'default','mailbox.syncOutbound','{}' WHERE (SELECT count(*) FROM dirty)=${limit})
  SELECT (SELECT count(*)::int FROM changed) AS n,(SELECT count(*)::int FROM dirty) AS scanned,(SELECT count(*)::int FROM queued) AS queued`);
  const {n,queued,scanned}=result.rows[0]!;
  if (queued) try { await runtime.wake?.(queued,'webhook'); } catch { /* Durable. */ }
  if (scanned===limit) try {await runtime.wake?.(1);}catch{/* Durable continuation. */}
  return n;
}

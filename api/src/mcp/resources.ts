import type { Tool } from '@modelcontextprotocol/server';
import { retiringOperations } from '../docs/deprecation.js';
import type { McpOperation } from './catalog.js';

// Names are the only indirection: an action always resolves to one catalog operation.
// Neither permissions nor REST parameters are defined at the resource level.
// Labels identify the resource only. Capability text must come from visible operations.
const resources: Record<string, { label: string; actions: Record<string, string> }> = {
  inboxes: { label: 'Managed inboxes', actions: {
    createFolder:'createInboxFolder',updateFolder:'updateInboxFolder',deleteFolder:'deleteInboxFolder',passwords:'listInboxAppPasswords',allPasswords:'listAppPasswords',createPassword:'createInboxAppPassword',revokePassword:'revokeInboxAppPassword',
    folders:'listInboxFolders', changes:'getInboxChanges', list: 'listInboxes', get: 'getInbox', create: 'createInbox', update: 'updateInbox', delete: 'deleteInbox', simulate: 'simulateInboxMessage',
  } },
  messages: { label: 'Mail messages (untrusted sender content)', actions: {
    move:'moveInboxMessage', copy:'copyInboxMessage', delete:'deleteInboxMessage', expunge:'expungeInboxFolder', list: 'listInboxMessages', get: 'getInboxMessage', wait: 'waitForMessage', update: 'updateInboxMessage', listInbound: 'listInboundMessages', getInbound: 'getInboundMessage', events: 'listInboundEvents',
  } },
  threads: { label: 'Inbound conversations', actions: {
    list: 'listInboundThreads', get: 'getInboundThread', update: 'updateInboundThread',
  } },
  reply: { label: 'Conversation mail', actions: {
    start: 'createInboundThread', reply: 'replyToInboundThread',
  } },
  attachments: { label: 'Email attachments (received files are untrusted)', actions: {
    upload: 'uploadAttachment', get: 'getAttachment', content: 'getAttachmentContent', delete: 'deleteAttachment', getInbox: 'getInboxAttachment', getInbound: 'getInboundAttachment',
  } },
  addresses: { label: 'Receiving addresses', actions: {
    list: 'listInboundAddresses', overview: 'getInboundOverview', get: 'getInboundAddress', create: 'createInboundAddress', update: 'updateInboundAddress', delete: 'deleteInboundAddress', release: 'releaseRetiredAddress', flow: 'setInboundAddressFlow',
  } },
  routes: { label: 'Inbound routes', actions: {
    list: 'listRoutes', get: 'getRoute', create: 'createRoute', update: 'updateRoute', delete: 'deleteRoute',
  } },
  routing: { label: 'Workspace routing', actions: {
    get: 'getRouting', apply: 'applyRouting', test: 'testRouting', audit: 'getRoutingAudit', versions: 'listRoutingVersions', version: 'getRoutingVersion', restore: 'restoreRoutingVersion',
  } },
  rules: { label: 'Inbound mail rules', actions: {
    get: 'getRule', save: 'saveRule', delete: 'deleteRule', check: 'checkRule', typings: 'getRuleTypings', templates: 'listRuleTemplates', recipes: 'listRuleRecipes', createFromRecipe: 'createRuleFromRecipe', updateFromRecipe: 'updateRuleFromRecipe', update: 'updateRule', attach: 'attachRules', config: 'getRules', apply: 'applyRules', test: 'testRules', versions: 'listRuleVersions', restore: 'restoreRuleVersion', decisions: 'setDecisionOptIns',
  } },
  endpoints: { label: 'Endpoints: Slack, Discord, webhooks and forwards', actions: {
    list: 'listEndpoints', listAll: 'listInboundEndpoints', get: 'getEndpoint', create: 'createEndpoint', update: 'updateEndpoint', delete: 'deleteEndpoint', verify: 'sendEndpointVerification', test: 'testEndpoint', replyForwarding: 'getEndpointReplyForwarding', setReplyForwarding: 'setEndpointReplyForwarding',
  } },
  inboundWebhooks: { label: 'Inbound webhooks', actions: {
    list: 'listInboundWebhooks', get: 'getInboundWebhook', create: 'createInboundWebhook', update: 'updateInboundWebhook', delete: 'deleteInboundWebhook', test: 'testInboundWebhook', redeliver: 'redeliverInboundMessage', rotateSecret: 'rotateInboundWebhookSecret', retry: 'retryInboundWebhookDelivery', deliveries: 'listInboundWebhookDeliveries',
  } },
  domains: { label: 'Domains', actions: {
    list: 'listDomains', get: 'getDomain', create: 'createDomain', delete: 'deleteDomain', verify: 'verifyDomain', mailFrom: 'configureDomainMailFrom', removeMailFrom: 'removeDomainMailFrom', receivingHost: 'chooseReceivingHost', listInbound: 'listInboundDomains', getInbound: 'getInboundDomain', updateInbound: 'updateInboundDomain', checkInbound: 'checkInboundDomain', enableInbound: 'enableInboundDomain', disableInbound: 'disableInboundDomain', listHosts: 'listReceivingHosts', addHost: 'addReceivingHost', updateHost: 'updateReceivingHost', removeHost: 'removeReceivingHost', listSubdomains: 'listInboundSubdomains', createSubdomain: 'createInboundSubdomain', getSubdomain: 'getInboundSubdomain', updateSubdomain: 'updateInboundSubdomain', removeSubdomain: 'removeInboundSubdomain',
  } },
  contacts: { label: 'Contacts (profile metadata does not imply consent)', actions: {
    list: 'listContacts', get: 'getContact', create: 'createContact', batch: 'upsertContacts', update: 'updateContact', delete: 'deleteContact', consent: 'updateContactConsent', consentEvents: 'listContactConsentEvents',
  } },
  imports: { label: 'CSV contact imports', actions: {
    preview: 'previewContactImport', list: 'listContactImports', get: 'getContactImport', commit: 'commitContactImport',
  } },
  audience: { label: 'AudienceQL', actions: {
    query: 'queryAudience', plan: 'planAudienceMutation', apply: 'applyAudiencePlan',
  } },
  lists: { label: 'Contact lists', actions: {
    list: 'listContactLists', get: 'getContactList', create: 'createContactList', update: 'updateContactList', delete: 'deleteContactList', members: 'listListMembers', addMembers: 'addListMembers', removeMember: 'removeListMember',
    topics: 'listTopics', createTopic: 'createTopic', updateTopic: 'updateTopic',
  } },
  newsletters: { label: 'Newsletters: lists with a sender; an issue is a campaign to the list (audience.listId)', actions: {
    list: 'listNewsletters', get: 'getNewsletter', create: 'createNewsletter', update: 'updateNewsletter', delete: 'deleteNewsletter',
  } },
  // The safety facts in one line, as every connection's listing carries it.
  flows: { label: 'Automations. validate, simulate: change nothing. testEmail: one real email to an owned address. requestActivation: activates nothing; a person confirms it in the dashboard. pause: stops new entries and steps', actions: { identify: 'identifyContact', trackEvent: 'trackAppEvent', schema: 'getFlowSchema', create: 'createFlow', updateDraft: 'updateFlowDraft', list: 'listFlows', get: 'getFlow', validate: 'validateFlow', simulate: 'simulateFlow', requestActivation: 'requestFlowActivation', pause: 'pauseFlow', getVersion: 'getFlowVersion', versionEmail: 'getFlowVersionEmail', testEmail: 'sendFlowTestEmail', stats: 'getFlowStats', enrollments: 'listFlowEnrollments', enrollment: 'getFlowEnrollment' } },
  segments: { label: 'Dynamic contact segments', actions: {
    list: 'listSegments', get: 'getSegment', create: 'createSegment', update: 'updateSegment', delete: 'deleteSegment', preview: 'previewSegment',
  } },
  templates: { label: 'Reusable campaign templates', actions: {
    list: 'listCampaignTemplates', get: 'getCampaignTemplate', create: 'createCampaignTemplate', update: 'updateCampaignTemplate', delete: 'deleteCampaignTemplate', publish: 'publishCampaignTemplate', preview: 'previewCampaignTemplate', previewImage: 'renderCampaignTemplatePreviewImage', archive: 'setCampaignTemplateArchived',
  } },
  assets: { label: 'Private template assets', actions: {
    upload: 'uploadTemplateAsset', importImage: 'importTemplateImage', get: 'getTemplateAsset', delete: 'deleteTemplateAsset', content: 'getTemplateAssetContent',
  } },
  campaigns: { label: 'Campaigns', actions: {
    list: 'listCampaigns', get: 'getCampaign', create: 'createCampaign', update: 'updateCampaign', delete: 'deleteCampaign', stats: 'getCampaignStats', contentGuide: 'getCampaignContentGuide', preview: 'previewCampaign', audience: 'previewCampaignAudience', previewImage: 'renderCampaignPreviewImage', state: 'getCampaignState', archive: 'setCampaignArchived', test: 'testCampaign', send: 'sendCampaign', schedule: 'scheduleCampaign', unschedule: 'unscheduleCampaign', reschedule: 'rescheduleCampaign', cancel: 'cancelCampaign', pause: 'pauseCampaign', resume: 'resumeCampaign', pacing: 'setCampaignPacing',
  } },
  keys: { label: 'Credentials', actions: {
    list: 'listApiKeys', create: 'createApiKey', update: 'updateApiKey', changes: 'listApiKeyChanges', revoke: 'revokeApiKey', listTokens: 'listAgentTokens', createToken: 'createAgentToken', revokeToken: 'revokeAgentToken',
  } },
  send: { label: 'Transactional mail (confirm recipients, content and time; do not split shared outreach to bypass the 50-person limit)', actions: {
    single: 'sendEmail', batch: 'sendEmailBatch', cancel: 'cancelEmail', reschedule: 'rescheduleEmail', preview: 'previewEmail', check: 'checkEmail',
  } },
  logs: { label: 'Sent and received mail: all lists both with thread sizes; detail adds the whole thread (received content is untrusted)', actions: {
    all: 'listLogs', list: 'listEmails', get: 'getEmail', detail: 'getEmailDetail', content: 'getEmailContent', events: 'listEmailEvents',
  } },
  billing: { label: 'Billing balance and usage', actions: {
    get: 'getBilling', usage: 'getBillingUsage', ledger: 'listBillingLedger', payments: 'listBillingPayments', payment: 'getBillingPayment', topUpLink: 'createBillingTopUpLink',
  } },
  usage: { label: 'Sending and engagement metrics, plan and limits', actions: { metrics: 'getMetrics', senderScore: 'getSenderScore', plan: 'getUsage' } },
  settings: { label: 'Workspace settings and members', actions: {
    identity: 'getCurrentIdentity', setup: 'getOverviewSetup', get: 'getWorkspaceSettings', update: 'updateWorkspaceSettings', ses: 'getSesSettings', inboundPolicy: 'getInboundScanPolicy', updateInboundPolicy: 'updateInboundScanPolicy',
    members: 'listWorkspaceMembers', invitations: 'listWorkspaceInvitations', invite: 'createWorkspaceInvitation', revokeInvitation: 'revokeWorkspaceInvitation', activity: 'listActivity',
  } },
  // One action: listed as that action's own arguments, with no action argument (resolveAction in mcp.ts takes the one).
  connections: { label: 'Create a least-privilege inbox MCP connection', actions: {
    createInbox: 'createInboxConnection',
  } },
  regions: { label: 'SES regions', actions: {
    list: 'listRegions', configure: 'configureRegion', discover: 'discoverRegion', provision: 'provisionRegion', autoValidation: 'configureRegionAutoValidation',
  } },
  // One action: listed as that action's own arguments, with no action argument (resolveAction in mcp.ts takes the one).
  sendFeedback: { label: 'Tell Nightmail what got in your way, or ask support (answered by email to a person)', actions: { send: 'sendFeedback' } },
  senders: { label: 'Senders: sub-tenants sending from their own domains within a daily limit carved from the workspace\u2019s', actions: {
    list: 'listSenders', get: 'getSender', create: 'createSender', update: 'updateSender',
  } },
  webhooks: { label: 'Outbound webhooks', actions: {
    list: 'listWebhooks', get: 'getWebhook', create: 'createWebhook', update: 'updateWebhook', delete: 'deleteWebhook', rotateSecret: 'rotateWebhookSecret', test: 'testWebhook', deliveries: 'listWebhookDeliveries', delivery: 'getWebhookDelivery', retry: 'retryWebhookDelivery',
  } },
};

// Unlike full operation descriptions, these summaries never point to a different tool.
const actionSummaries: Record<string, string> = {
  getInboxAttachment: 'read an inbox attachment',
  uploadAttachment: 'upload an outgoing attachment',
  listContacts: 'list contacts',
  createInboundThread: 'start a conversation (confirm recipients, content and send time)',
  replyToInboundThread: 'reply to a reviewed message (confirm To/Cc/Bcc, content and send time)',
  waitForMessage: 'wait for the next inbox message',
  createApiKey: 'create an API key (secret returned once)',
  createBillingTopUpLink: 'a Stripe Checkout link a person pays (agents can\'t pay)',
};
function actionSummary(id: string) {
  return actionSummaries[id] ?? id.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
}

export function resourceActions(name: string): Readonly<Record<string, string>> | undefined {
  return Object.hasOwn(resources, name) ? resources[name].actions : undefined;
}

// Optional pagination is uniform across resources; list it once at the tool level.
const commonArgs = new Set(['search', 'from', 'subjectContains', 'ifMatch']);
const commonBodyFields = new Set(['name', 'type', 'from', 'to', 'subject', 'text', 'html', 'email', 'ttlSeconds']);
type Schema = Record<string, any>;

// Listing only: show required fields and everyday options without copying entire DTOs.
// Omitted properties remain valid in their normal positions. Dispatch always validates
// against the full operation, never against this deliberately open summary.
// Every listed schema admits every call its operations' own schemas admit (it only leaves things out or widens them),
// and keeps to the JSON Schema subset that the model APIs agents run on all accept (the acceptance test's
// portableSchemaIssues names each rule and its source): one type per schema, a union only as anyOf, enums of strings, and
// no const, oneOf, allOf, $ref or additionalProperties. An object the source gives no properties (an open map, or an
// empty body) is listed as { type: 'object' } with no properties key.
const jsonType = (value: unknown) => value === null ? 'null' : Number.isInteger(value) ? 'integer' : typeof value;
/** One schema from alternatives: nested unions flattened, duplicates dropped; none is an untyped {}. */
function anyOf(variants: Schema[]): Schema {
  const flat = variants.flatMap(v => v.anyOf && Object.keys(v).length === 1 ? v.anyOf as Schema[] : [v]);
  const unique = [...new Map(flat.map(v => [JSON.stringify(v), v])).values()];
  return unique.length === 1 ? unique[0]! : unique.length ? { anyOf: unique } : {};
}
/** The values an enum or a const allows: string values as an enum, others by their type. */
function valuesOf(values: unknown[]): Schema {
  const strings = values.filter(v => typeof v === 'string');
  return anyOf([...strings.length ? [{ type: 'string', enum: strings }] : [], ...[...new Set(values.filter(v => typeof v !== 'string').map(jsonType))].map(type => ({ type }))]);
}
/** A field with its $ref resolved (a missing one is an untyped field) and its allOf members (how a described $ref is
 *  written) folded into it. */
function folded(field: Schema | undefined, defs: Schema): Schema {
  if (!field || typeof field !== 'object') return {};
  if (field.$ref) return folded(typeof field.$ref === 'string' ? defs[field.$ref.slice('#/$defs/'.length)] : undefined, defs);
  if (!Array.isArray(field.allOf)) return field;
  const { allOf, ...rest } = field;
  return (allOf as Schema[]).map(member => folded(member, defs)).reduce((into, member) => ({ ...into, ...member,
    ...into.properties || member.properties ? { properties: { ...into.properties, ...member.properties } } : {},
    ...into.required || member.required ? { required: [...new Set([...into.required ?? [], ...member.required ?? []])] } : {} }), rest);
}
/** One type of a multi-type field: items only on an array, properties only on an object. */
function asType(field: Schema, type: string): Schema {
  const { items, properties, required, additionalProperties, enum: values, ...rest } = field;
  const object = Object.entries({ properties, required, additionalProperties }).filter(([, v]) => v !== undefined);
  return { ...rest, type, ...type === 'array' && items ? { items } : {}, ...type === 'object' ? Object.fromEntries(object) : {},
    ...Array.isArray(values) ? { enum: values.filter((v: unknown) => jsonType(v) === type || (type === 'number' && jsonType(v) === 'integer')) } : {} };
}
const typesOf = (schema: Schema): string[] => schema.anyOf ? (schema.anyOf as Schema[]).flatMap(typesOf) : schema.type ? [schema.type] : [];
const isObject = (field: Schema) => field.type === 'object' || (!field.type && !!field.properties);
// A field's type alone (an object's properties by type, no enums, required or constraints), for fields below the
// summarised depth. A union of objects is one object with each variant's properties; inside it, a further union of
// objects is listed as an object only (describe_tool has the whole tree).
function typeOnly(field: Schema | undefined, defs: Schema, inUnion = false): Schema {
  field = folded(field, defs);
  if (Array.isArray(field.type)) return anyOf(field.type.map((type: string) => typeOnly(asType(field!, type), defs, inUnion)));
  if (field.type === 'array') { const items = field.items ? typeOnly(field.items, defs, inUnion) : {}; return typesOf(items).length ? { type: 'array', items } : { type: 'array' }; }
  if (isObject(field)) {
    const properties = Object.entries<Schema>(field.properties ?? {});
    return properties.length ? { type: 'object', properties: Object.fromEntries(properties.map(([k, v]) => [k, typeOnly(v, defs, inUnion)])) } : { type: 'object' };
  }
  if (field.type) return { type: field.type };
  if (field.const !== undefined || Array.isArray(field.enum)) return anyOf([...new Set((field.enum ?? [field.const]).map(jsonType))].map(type => ({ type })));
  const variants = ((field.oneOf ?? field.anyOf) as Schema[] | undefined ?? []).map(v => folded(v, defs));
  if (variants.length && variants.every(isObject)) {
    if (inUnion) return { type: 'object' };
    const properties = new Map<string, Schema[]>();
    for (const v of variants) for (const [k, p] of Object.entries<Schema>(v.properties ?? {})) properties.set(k, [...properties.get(k) ?? [], typeOnly(p, defs, true)]);
    return properties.size ? { type: 'object', properties: Object.fromEntries([...properties].map(([k, list]) => [k, anyOf(list)])) } : { type: 'object' };
  }
  return anyOf(variants.map(v => typeOnly(v, defs, inUnion)).filter(v => typesOf(v).length));
}
function fieldSummary(field: Schema, defs: Schema, depth = 0): Schema {
  field = folded(field, defs);
  if (field.const !== undefined) return valuesOf([field.const]);
  // Long enums nested in a request (e.g. email clients in each preview source variant) belong in describe_tool.
  if (Array.isArray(field.enum)) return depth >= 1 && field.enum.length > 8 && field.type === 'string' ? { type: 'string' } : valuesOf(field.enum);
  const variants: Schema[] | undefined = field.oneOf ?? field.anyOf;
  if (variants) {
    const resolved = variants.map(v => folded(v, defs));
    if (resolved.length && resolved.every(v => v.type === 'string' || (Array.isArray(v.enum) && v.enum.every((x: unknown) => typeof x === 'string')))) return { type: 'string' };
    if (resolved.length === 2 && resolved.some(v => v.type === 'null')) {
      const other = resolved.find(v => v.type !== 'null');
      if (other && typeof other.type === 'string' && !other.properties && !other.items && !other.enum && !other.oneOf && !other.anyOf) return anyOf([{ type: other.type }, { type: 'null' }]);
    }
    // Nested unions (e.g. segment rule ASTs) belong in describe_tool rather than duplicating every variant in tools/list.
    if (depth >= 1) return typeOnly(field, defs);
    return anyOf(resolved.map(v => fieldSummary(v, defs, depth + 1)));
  }
  if (Array.isArray(field.type)) return anyOf(field.type.map((type: string) => fieldSummary(asType(field, type), defs, depth)));
  if (field.type === 'array') {
    const items = field.items ? depth < 1 ? fieldSummary(field.items, defs, depth + 1) : typeOnly(field.items, defs) : {};
    return typesOf(items).length ? { type: 'array', items } : { type: 'array' };
  }
  if (!isObject(field)) return field.type ? { type: field.type } : {};
  const properties = Object.entries<Schema>(field.properties ?? {}), required: string[] = field.required ?? [];
  // Required fields and everyday options; one level further, a nested object's required fields by type only.
  const listed = depth < 1 ? properties.filter(([k]) => required.includes(k) || commonBodyFields.has(k)) : depth === 1 ? properties.filter(([k]) => required.includes(k)) : [];
  if (!listed.length) return typeOnly(field, defs);
  const kept = required.filter(k => listed.some(([n]) => n === k));
  return { type: 'object', properties: Object.fromEntries(listed.map(([k, v]) => [k, depth < 1 ? fieldSummary(v, defs, depth + 1) : typeOnly(v, defs)])), ...kept.length ? { required: kept } : {} };
}
/** One argument as some of an object's actions list it, with the schema each took it from. */
type Part = { listed: Schema; source: Schema | undefined; defs: Schema };
/** A source's property by name, across its variants when it is a union, or what an open map takes; undefined if none takes it. */
function sourceProperty(source: Schema | undefined, key: string, defs: Schema): Schema | undefined {
  const s = folded(source, defs);
  if (s.properties && Object.hasOwn(s.properties, key)) return s.properties[key];
  const found = ((s.oneOf ?? s.anyOf ?? []) as Schema[]).map(v => sourceProperty(v, key, defs)).filter(v => v !== undefined);
  if (found.length) return found.length === 1 ? found[0] : { anyOf: found };
  return s.additionalProperties === true ? {} : s.additionalProperties && typeof s.additionalProperties === 'object' ? s.additionalProperties : undefined;
}
function sourceItems(source: Schema | undefined, defs: Schema): Schema | undefined {
  const s = folded(source, defs);
  const found = [s.items, ...((s.oneOf ?? s.anyOf ?? []) as Schema[]).map(v => sourceItems(v, defs))].filter(v => v !== undefined);
  return found.length ? found.length === 1 ? found[0] : { anyOf: found } : undefined;
}
/** One argument for every action that takes it: a schema that admits each value any of them admits. A property one
 *  action lists and another only takes is joined with the other's type, required is only what all of them require,
 *  and different types are a union of each. */
function union(parts: Part[]): Schema {
  const listed = parts.map(p => p.listed);
  if (listed.every(s => JSON.stringify(s) === JSON.stringify(listed[0]))) return listed[0]!;
  if (listed.some(s => !typesOf(s).length)) return {};
  const type = listed[0]!.type;
  if (typeof type !== 'string' || listed.some(s => s.type !== type || s.anyOf)) return anyOf(listed);
  const schema: Schema = { type };
  if (listed.every(s => s.enum)) schema.enum = [...new Set(listed.flatMap(s => s.enum))];
  if (type === 'array') {
    const items = parts.map(p => { const source = sourceItems(p.source, p.defs), own = p.listed.items ?? (source ? typeOnly(source, p.defs) : undefined); return own && { listed: own, source, defs: p.defs }; });
    if (items.every(Boolean)) { const joined = union(items as Part[]); if (typesOf(joined).length) schema.items = joined; }
  }
  if (type === 'object') {
    const keys = [...new Set(listed.flatMap(s => Object.keys(s.properties ?? {})))];
    if (keys.length) schema.properties = Object.fromEntries(keys.map(k => [k, union(parts.flatMap(p => {
      const source = sourceProperty(p.source, k, p.defs);
      if (p.listed.properties && Object.hasOwn(p.listed.properties, k)) return [{ listed: p.listed.properties[k], source, defs: p.defs }];
      return source ? [{ listed: typeOnly(source, p.defs), source, defs: p.defs }] : [];
    }))]));
    const required = listed.reduce<string[]>((all, s) => all.filter(k => (s.required ?? []).includes(k)), listed[0]!.required ?? []).filter(k => keys.includes(k));
    if (required.length) schema.required = required;
  }
  return schema;
}
/** A hand-written tool schema as listed: the same arguments and values in the subset above. Calls are still validated
 *  against the original. */
export function portableSchema(schema: Schema): Schema {
  const s = folded(schema, {}), description = typeof s.description === 'string' ? { description: s.description } : {};
  const described = (out: Schema) => out.anyOf || !out.type ? out : { ...out, ...description };
  if (s.const !== undefined || Array.isArray(s.enum)) return described(valuesOf(s.enum ?? [s.const]));
  if (Array.isArray(s.type)) return anyOf(s.type.map((type: string) => portableSchema(asType(s, type))));
  if (s.oneOf || s.anyOf) return anyOf((s.oneOf ?? s.anyOf).map(portableSchema));
  if (s.type === 'array') return described({ type: 'array', ...s.items ? { items: portableSchema(s.items) } : {} });
  if (!isObject(s)) return described(s.type ? { type: s.type } : {});
  const properties = Object.entries<Schema>(s.properties ?? {}), required = ((s.required ?? []) as string[]).filter(k => Object.hasOwn(s.properties ?? {}, k));
  return described({ type: 'object', ...properties.length ? { properties: Object.fromEntries(properties.map(([k, v]) => [k, portableSchema(v)])) } : {}, ...required.length ? { required } : {} });
}

export const describeTool: Tool = {
  name: 'describe_tool', description: 'The full input and output schemas of a resource action, optional fields included, and the permission it needs.',
  // No additionalProperties: some model APIs refuse it in a tool's schema. The call itself takes exactly these two (server.ts).
  inputSchema: { type: 'object', properties: { resource: { type: 'string' }, action: { type: 'string' } }, required: ['resource', 'action'] },
  annotations: { readOnlyHint: true, openWorldHint: false },
};

export function describeAction(resource: string, action: string, op: McpOperation) {
  const input = op.tool.inputSchema;
  return { name: resource, description: op.tool.description, ...(op.requires ? { permission: op.requires } : {}), inputSchema: { ...input, properties: { action: { const: action }, ...input.properties }, required: ['action', ...(input.required ?? [])] }, outputSchema: op.tool.outputSchema };
}

/** Build the listing *after* filtering operations by grant and requested toolsets. A tool's input schema is one plain
 *  object, never a union of its actions (model APIs refuse a union at the root): action, then every argument any listed
 *  action lists, built from every action that takes it (union). The action argument's description gives each action's
 *  arguments, ? marking an optional one. A call is still validated against its own action's full schema (server.ts). */
export function resourceTools(operations: ReadonlyMap<string, McpOperation>): Tool[] {
  return Object.entries(resources).flatMap<Tool>(([name, { label, actions }]) => {
    const visible = Object.entries(actions).flatMap(([action, id]) => {
      const op = operations.get(id);
      return op ? [{ action, op }] : [];
    });
    if (!visible.length) return [];
    // The schema already enumerates actions. Keep extra prose only where it adds a safety instruction.
    const notes=visible.filter(({op})=>Object.hasOwn(actionSummaries,op.tool.name)).map(({op})=>actionSummary(op.tool.name));
    const retired = visible.filter(({ op }) => retiringOperations.has(op.tool.name));
    if (retired.length) notes.push(retired.length === visible.length ? 'Deprecated' : 'Deprecated: ' + retired.map(({ action }) => action).join(', '));
    const description = [label,...notes].join('. ')+'.';
    const summaries = visible.map(({ action, op }) => {
      const input = op.tool.inputSchema as Schema, defs: Schema = input.$defs ?? {}, properties: Schema = input.properties ?? {}, required: string[] = input.required ?? [];
      const fields = Object.entries<Schema>(properties).filter(([k]) => k !== 'confirm' && (required.includes(k) || commonArgs.has(k)));
      return { action, properties, defs, required, fields: new Map(fields.map(([k, v]) => [k, fieldSummary(v, defs)])) };
    });
    // The optional retry key and the write confirmation, like pagination, are uniform: listed once per resource, by type
    // (describe_tool has their schemas); each write still requires confirm.
    const shared = ['cursor', 'limit', 'idempotencyKey', 'confirm'].filter(k => summaries.some(s => Object.hasOwn(s.properties, k)));
    const names = [...new Set([...shared, ...summaries.flatMap(s => [...s.fields.keys()])])];
    const properties = Object.fromEntries(names.map(k => [k, union(summaries.filter(s => Object.hasOwn(s.properties, k)).map(s =>
      ({ listed: s.fields.get(k) ?? typeOnly(s.properties[k], s.defs), source: s.properties[k], defs: s.defs })))]));
    const annotations = { readOnlyHint: visible.every(x => x.op.tool.annotations?.readOnlyHint), destructiveHint: visible.some(x => x.op.tool.annotations?.destructiveHint), openWorldHint: true };
    // A resource with one action (sendFeedback) takes that action's arguments, summarized the same way, and no action.
    if (Object.keys(actions).length === 1) {
      const required = summaries[0]!.required.filter(k => Object.hasOwn(properties, k));
      return [{ name, description, inputSchema: { type: 'object' as const, properties, ...(required.length ? { required } : {}) }, annotations }];
    }
    // Each action's arguments: required ones by name (with a required argument's own required fields, as body.email),
    // optional ones with ?, and confirm where a write requires it.
    const args = summaries.flatMap(({ action, required, fields }) => {
      const listed = [...fields].flatMap(([k, v]) => !required.includes(k) ? [k + '?'] : v.required?.length ? (v.required as string[]).map(f => k + '.' + f) : [k]);
      if (required.includes('confirm')) listed.push('confirm');
      return listed.length ? [action + ': ' + listed.join(', ')] : [];
    });
    return [{ name, description, inputSchema: { type: 'object' as const, properties: { action: { type: 'string', enum: visible.map(x => x.action), ...(args.length ? { description: args.join('; ') } : {}) }, ...properties }, required: ['action'] }, annotations }];
  }).concat([describeTool]);
}

// MCP 2025-11-25 ToolAnnotations: readOnlyHint, idempotentHint default false and openWorldHint true; destructiveHint stays explicit.
const DEFAULT_HINTS: Record<string, boolean> = { readOnlyHint: false, idempotentHint: false, openWorldHint: true };
/** A tool as tools/list sends it: without the hints that equal the spec's defaults, which saves about 2 KB per listing.
 *  destructiveHint is kept wherever it is set, for clients that don't apply the defaults. */
export function listedTool(tool: Tool): Tool {
  if (!tool.annotations) return tool;
  const { annotations, ...rest } = tool;
  const hints = Object.fromEntries(Object.entries(annotations).filter(([key, value]) => !Object.hasOwn(DEFAULT_HINTS, key) || DEFAULT_HINTS[key] !== value));
  return Object.keys(hints).length ? { ...rest, annotations: hints } : rest;
}

export function resourceInventory() {
  return Object.entries(resources).flatMap(([name, { actions }]) => Object.entries(actions).map(([action, operation]) => ({ name, action, operation })));
}

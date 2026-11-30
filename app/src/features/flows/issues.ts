import type { FlowIssue } from '../../data/flows'
import { FLOW_LIMITS } from '../../../../api/src/flows/limits'
import { issueTarget, type FlowGraph, type GraphStep } from './graph'

// validateFlow's issues (api/src/flows/definition.ts and validate.ts) as short sentences for the person looking at the
// graph. The API's own messages are for whoever edits the definition (an agent), so the page never shows them: a code
// without a sentence here gets one generic line.

type Kind = GraphStep['kind']
const thing = (kind: Kind | undefined) => kind === 'send' ? 'email' : kind === 'wait' ? 'wait' : 'step'
const unescape = (part: string | undefined) => part?.replaceAll('~1', '/').replaceAll('~0', '~')
const days = (ms: number) => ms / 86_400_000

/** A shape problem, by the field it is at: the whole flow's first, then a step's. */
function shape(path: string[], kind: Kind | undefined): string | undefined {
  switch (path[0]) {
    case 'name': return 'This flow needs a name.'
    case 'from': return 'This flow needs a valid sender address.'
    case 'trigger': return 'This flow needs an event that starts it.'
    case 'start': return 'This flow needs a first step.'
    case 'caps': return 'This flow needs its daily limits.'
    case 'reentry': return 'People can go through a flow only once.'
    case 'steps': break
    default: return undefined
  }
  switch (path[2]) {
    case 'template': return 'This email needs a template.'
    case 'variables': return 'This email’s values need fixing.'
    case 'skipIf': return 'This email’s skip rule needs fixing.'
    case 'topicId': return 'This email’s topic needs fixing.'
    case 'duration': return 'This wait needs a length.'
    case 'next': return `This ${thing(kind)} doesn’t lead anywhere yet.`
    default: return undefined
  }
}
function sentence(issue: FlowIssue, kind: Kind | undefined, totals: { sends: number; steps: number }): string | undefined {
  const path = String(issue.pointer ?? '').split('/').slice(1).map(part => unescape(part)!), variable = path[2] === 'variables' ? path[3] : undefined
  switch (issue.code) {
    case 'UNKNOWN_STEP': return path[0] === 'start' ? 'The first step doesn’t exist yet.' : `This ${thing(kind)} leads to a step that doesn’t exist yet.`
    case 'NO_EXIT': return `This ${thing(kind)} doesn’t lead anywhere yet.`
    case 'CYCLE': return `This ${thing(kind)} leads back to an earlier step.`
    case 'UNREACHABLE_STEP': return `Nothing leads to this ${thing(kind)} yet.`
    case 'WAIT_OUT_OF_RANGE': return `A wait lasts from 1 minute to ${days(FLOW_LIMITS.waitMaxMs)} days.`
    case 'RUN_TOO_LONG': return `The waits add up to more than ${days(FLOW_LIMITS.runMaxMs)} days.`
    case 'TOO_MANY_STEPS': return `A flow can have up to ${FLOW_LIMITS.steps} steps. This one has ${totals.steps}.`
    case 'TOO_MANY_SENDS': return `A flow can have up to ${FLOW_LIMITS.sends} emails. This one has ${totals.sends}.`
    case 'CAPS_OUT_OF_RANGE': return path[1] === 'perContact24h' ? 'The daily limit per person is out of range.' : 'The daily limit for the flow is out of range.'
    case 'FALLBACK_REQUIRED': return variable ? `{{${variable}}} needs a fallback.` : 'A value in this email needs a fallback.'
    case 'UNBOUND_TEMPLATE_VARIABLE': return variable ? `{{${variable}}} has no value in this email.` : 'A value is missing from this email.'
    case 'TEMPLATE_NOT_FOUND': return 'This email’s template doesn’t exist.'
    case 'TEMPLATE_NOT_PUBLISHED': return 'This email has no published template yet.'
    case 'TEMPLATE_REVISION_CHANGED': return 'This email’s template changed since it was chosen.'
    case 'TEMPLATE_HAS_ATTACHMENTS': return 'This email has attachments, which flows can’t send.'
    case 'TEMPLATE_CONTENT_INVALID': return variable ? `The value of {{${variable}}} can’t be sent.` : 'This email’s content can’t be sent as it is.'
    case 'TOPIC_NOT_FOUND': return 'This email’s topic doesn’t exist or is archived.'
    case 'FROM_NOT_VERIFIED': return 'This flow can’t send from that address yet.'
    case 'POSTAL_ADDRESS_REQUIRED': return 'This workspace needs a postal address.'
    case 'UNSUPPORTED_IN_THIS_RELEASE': return path[0] === 'trigger' ? 'Flows can only start on an app event.' : path[0] === 'steps' ? `This ${thing(kind)} uses something flows can’t do yet.` : 'This flow uses something flows can’t do yet.'
    case 'SCHEMA_INVALID': return shape(path, kind)
    default: return undefined
  }
}
/** The issues as sentences: by the step each belongs to, the trigger's, and those about the whole flow; each sentence once. */
export function placeIssues(issues: FlowIssue[], graph: FlowGraph, definition: unknown) {
  const steps = [...graph.path, ...graph.detached], kinds = new Map(steps.map(step => [step.node, step.kind]))
  const written = (definition as { steps?: unknown } | null)?.steps, all = typeof written === 'object' && written !== null ? Object.values(written) : []
  const totals = { steps: all.length, sends: all.filter(step => (step as { type?: unknown } | null)?.type === 'send').length }
  const byNode = new Map<string, string[]>(), trigger: string[] = [], general: string[] = []
  for (const issue of issues) {
    const at = issueTarget(issue), node = typeof at === 'object' && kinds.has(at.step) ? at.step : undefined
    const list = at === 'trigger' ? trigger : node === undefined ? general : byNode.get(node) ?? byNode.set(node, []).get(node)!
    const text = sentence(issue, node === undefined ? undefined : kinds.get(node), totals) ?? (list === general ? 'Something in this flow needs fixing.' : 'Something in this step needs fixing.')
    if (!list.includes(text)) list.push(text)
  }
  return { byNode, trigger, general }
}

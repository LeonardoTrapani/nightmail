export type ForwardScope = 'all' | 'own-mx';

/** Which received mail an incomplete DMARC check keeps from forwarding. The shared junk preset changes only when
 * the rule applies to all receiving, since its script runs for mail from either source. */
export const NOT_EVALUATED_FORWARDS: ForwardScope = 'own-mx';

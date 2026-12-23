import { gate } from '../gate.js';
import { unfenced } from '../agent/projection.js';

/**
 * A chat answer as it is written, released to the panel a word behind the model. Only text the output gate has passed
 * is sent, and only whole words: the word still being written is held back (a credential, a harness tag or a confirm
 * link has no white space in it, so it is checked whole before any of it goes), and so is everything from a private
 * key's header on. Once the gate objects nothing more is sent: the turn's end checks the whole answer again and
 * replaces what the panel showed (message.end, support/PROTOCOL.md §4.2). Parts are joined as the final text is.
 */
const LIVE_LIMIT = 16_000;
/** Where the word that contains (or ends at) `at` starts. A backward scan: a regex from the front is quadratic in long words. */
const wordStart = (text: string, at: number) => { while (at > 0 && !/\s/.test(text[at - 1]!)) at--; return at; };

export class AnswerStream {
  /** What the panel has so far: always a prefix of the answer, with the fence's escapes undone. */
  sent = '';
  private done = '';
  private part = '';
  private stopped = false;
  constructor(private readonly emit: (delta: string) => void) {}
  /** The held word only grows until white space arrives, so nothing can be released (or needs checking) before then. */
  delta(text: string) { this.part += text; if (/\s/.test(text)) this.release(false); }
  /** A part ended: `text` is the part whole, as the runtime kept it. */
  end(text: string) {
    const whole = text.trim();
    this.part = '';
    if (whole) this.done = this.done ? `${this.done}\n\n${whole}` : whole;
    this.release(true);
  }
  private release(complete: boolean) {
    if (this.stopped) return;
    const writing = complete ? '' : this.part.trimStart();
    const all = unfenced(!writing ? this.done : this.done ? `${this.done}\n\n${writing}` : writing);
    let cut = all.length;
    if (writing) {
      cut = wordStart(all, all.length);
      // From the start of the word the header is in: the dashes can be the tail of a credential written against it.
      const key = all.indexOf('-----BEGIN');
      if (key >= 0) cut = Math.min(cut, wordStart(all, key));
    }
    const next = all.slice(0, cut).trimEnd();
    if (next.length <= this.sent.length) return;
    // Each release checks the whole answer so far; past this length the rest arrives with message.end.
    if (next.length > LIVE_LIMIT) { this.stopped = true; return; }
    if (!next.startsWith(this.sent) || !gate(next).ok) { this.stopped = true; return; }
    this.emit(next.slice(this.sent.length));
    this.sent = next;
  }
}
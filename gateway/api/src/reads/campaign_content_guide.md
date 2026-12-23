# Nightmail campaign and template content

Campaign and template `html` is **block HTML**: a small HTML vocabulary that maps exactly onto the
dashboard composer's blocks. Anything written through the API opens as editable blocks
for people, and anything people compose comes back to you in the same form. Nightmail
applies the email design (fonts, spacing, colours, button and layout styling) when it
renders; the content itself carries structure only. The server rejects anything outside
this vocabulary with a 422 that names the offending tag or attribute.

## Blocks (top level, in reading order)

| Block | HTML | Attributes |
| --- | --- | --- |
| Heading | `<h1>`, `<h2>`, `<h3>` | `align` = left, center or right |
| Paragraph | `<p>` | `align` |
| Bullet list | `<ul><li>…</li></ul>` | — |
| Numbered list | `<ol start="1"><li>…</li></ol>` | `start` |
| Quote | `<blockquote><p>…</p></blockquote>` | — |
| Code block | `<pre><code>…</code></pre>` | — |
| Divider | `<hr>` | — |
| Image | `<img src alt width height>` | `src` is `https://…` or `cid:<contentId>` for an uploaded inline attachment; `width`/`height` in pixels or `width` as a percentage; `align` |
| Linked image | `<a href="https://…"><img …></a>` | — |
| Button | `<a data-button href="https://…">Label</a>` | `align` (default left). `href="#"` is accepted as a draft placeholder but blocks review. |
| Columns | `<div data-columns="2"><div data-column>…</div><div data-column>…</div></div>` | `data-columns` is 2, 3 or 4 and must match the number of `data-column` children. Columns hold blocks but not nested columns. |
| Styled section | `<section style="…">…</section>` | Holds blocks and provides an email-safe background, border, radius, spacing and typography surface. Sections cannot nest or sit inside columns. |

List items hold inline content and may contain a nested `<ul>`/`<ol>`; `<li><p>…</p></li>` is also accepted.

### Images in templates

For an existing public image, call `importTemplateImage`. Add the returned `asset.id` to
the template draft's `attachments` and use its returned `cid:…` value as the image
`src`. This produces a stable private asset that renders in the dashboard, campaigns and
`previewTemplate`. Direct HTTPS image URLs remain valid email content, but the dashboard
does not load remote images because they can track the viewer; do not use Browser Control to
work around that privacy boundary.

## Email-safe styles

The composer’s Design panel and MCP use the same constrained inline `style` contract. Styles
round-trip between the visual editor, block HTML, dashboard preview, MCP PNG preview and delivered
email. Supported properties are `color`, `background-color`, `font-size` (12–48 px),
`font-weight` (400–700), `line-height`, `letter-spacing`, `text-decoration`, padding
sides/shorthands (up to 64 px), border color/style/width (up to 4 px), corner radii (up to
24 px), and width/height. Use styles on headings, paragraphs, lists/items, quotes, code blocks,
dividers, images, buttons, column cells and styled sections. Nightmail canonicalizes these values
and rejects positioning, display changes, CSS variables, calculations, URLs, expressions,
`!important`, selectors and any other CSS.

## Inline formatting (inside headings, paragraphs, list items, quotes, buttons)

`<strong>`, `<em>`, `<u>`, `<s>`, `<code>`, `<sup>`, `<br>`, links as
`<a href="https://… | mailto: | tel:">text</a>` (optional `target="_blank"`), and
`<span style="text-transform:uppercase">` for small caps. Buttons may not contain links.

## Campaign personalization

Use `{{name}}` placeholders in text and in quoted `href`/`alt` attributes. Values come
from the contact (`{{email}}`, `{{name}}` and contact properties such as `{{firstName}}`),
then the campaign `defaults` (the dashboard's fallback values). `{{email}}` always has a value;
give every other placeholder a default, because one contact without a value fails the launch.
Tests use `data`, then `defaults`. Values are escaped automatically.

On Hosted sending, every recipient's copy is screened before it is sent, but each distinct copy only
once: personalizing with a handful of values (first names, plans, cities) costs a screen per distinct
copy, not per recipient. The campaign's own copy and each copy may hold 131,072 bytes of screened
text (the HTML's text, alt and title text, plus the text part).

Templates are reusable campaign drafts and may use the same placeholders in their subject and HTML.
A campaign created from a template copies them: give it a default for each one (other than
`{{email}}`) before it launches, then edit the rest of its copy as that campaign needs.

## Unsubscribe

Nightmail adds an Unsubscribe link at the end of every campaign email and the one-click
`List-Unsubscribe` headers. The link is on Nightmail's link domain, `links.nightmailedge.com`, so
there is no DNS record to add for it (a self-hosted installation links on its own address instead).
Under the link it shows the workspace's postal address, which US law
(CAN-SPAM) requires: set `postalAddress` with updateWorkspaceSettings before sending or scheduling a
campaign (until then both refuse with `POSTAL_ADDRESS_REQUIRED`); don't repeat it in the content.

To send people to your own unsubscribe or preference page, set the campaign's or template's
`unsubscribePageUrl` (HTTPS). The footer link then opens that page with
`unsubscribe_token=<token>` added; your page records the opt-out by POSTing the token to
`/unsubscribe/<token>` on this API. Mail clients' one-click unsubscribes still reach Nightmail.
Every opt-out marks the contact `unsubscribed`, stops later campaigns to them and sends a
`contact.subscription_changed` webhook event.

A campaign about one kind of mail can name a topic (`topicId`, from listTopics): it then skips the people
who opted out of that topic, and its unsubscribe opts people out of that topic alone (their other
marketing goes on). The footer link opens a preference page with the topics they get, to clear, and
Unsubscribe from all; it never turns a topic on (record that with updateContactConsent and topicId).
Unsubscribed from all always wins over a topic. Not on a required notice.

## Required notices

A required notice (`requiredNotice: true`, where the workspace has them) has no Unsubscribe link:
its footer is the postal address alone, and it also reaches people who unsubscribed from marketing.
Its content is the notice and nothing else, no offer or promotion. Say in it why the reader gets it
(for example "You're getting this because you have an account with us and this change affects
your invoices") and where to ask about it (a reply address or a help page).

## Not allowed

Any other element (`div` without `data-columns`/`data-column`, `table`,
`span` without the uppercase style, `img` with `http://` or `data:` sources, `script`,
`style`, `iframe`, forms), `class`, `id`, unsupported inline style properties, event
handlers, comments, and document wrappers (`<!doctype>`, `<html>`, `<head>`, `<body>`).

## Example

```html
<h1>Welcome, {{name}}</h1>
<p>Thanks for joining. Here is what is new this month:</p>
<ul>
  <li><strong>Faster search</strong> across every project</li>
  <li>Shared templates for your team</li>
</ul>
<img src="https://cdn.example.com/launch.png" alt="Launch screenshot" width="560">
<a data-button href="https://example.com/whats-new" align="center">See what's new</a>
<hr>
<p align="center">You are receiving this because you signed up at example.com.</p>
```

## Working with people

Fetch a campaign with findCampaigns or a template with findTemplates to read the current
block HTML, including edits made in the dashboard composer. Send the complete replacement
`html` with saveCampaign or saveTemplate at the current revision; the dashboard reflects it
live. Preview campaigns through previewCampaign and templates through previewTemplate; neither
workflow requires browser automation.
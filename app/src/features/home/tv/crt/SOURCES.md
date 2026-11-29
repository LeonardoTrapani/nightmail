# The man in the glass: where the film came from

`someone.mp4` is the man who appears in the dark screen once the set has been switched off (tv.tsx). He is nobody
real: no photograph or recording of a person was used.

| Step | What was made | Made with |
| --- | --- | --- |
| The still | a man standing in a dark room, from a text description, then the same picture with everything but him made black | Gemini image generation (Gemini Nano Banana 2.1), through OpenCode on Anomaly's account |
| The movement | eight seconds from that still as the first frame: he blinks, tilts his head, takes a step nearer | MiniMax H3, through Higgsfield, on an Anomaly team member's account |
| The file | scaled to 640 x 480, its levels raised (it is kept brighter than it is shown), encoded as H.264 without sound | ffmpeg |

Terms: each service's own terms of use govern what it generates; the film is in the repository for this page on
those terms.

# What stands along the table: where the photographs came from

The seven photographs of `../along` (along.tsx), each 1440 x 860. None is a photograph of a real product, and none has
words or a mark on it: the figures on the calculator's paper are the page's own type over it.

| File | Size | What was made | Made with |
| --- | --- | --- | --- |
| `send.webp` | 34,500 bytes | a wire letter tray of airmail envelopes | as below, then the tray scaled to 82% and laid on `bare` (ImageMagick) |
| `receive.webp` | 22,876 bytes | a telephone answering machine | as below, faint marks on its five keys smoothed away, then scaled to 80% and laid on `bare` (ImageMagick) |
| `agent.webp` | 26,432 bytes | a wind-up tin robot holding an envelope | as below |
| `campaign.webp` | 28,472 bytes | a rotary card file | as below |
| `price.webp` | 25,300 bytes | a printing calculator | as below |
| `open.webp` | 50,434 bytes | a portable radio with its back off | as below, the false lettering on three of its capacitors smeared away (ImageMagick) |
| `bare.webp` | 16,468 bytes | the table with nothing on it | as below |

Each was made from `scene.webp` alone, with a text description that kept its table, camera and light and asked for no
text and no people: GPT Image (GPT Image 2.5 Sunburst), through OpenCode Console on Anomaly's account. Then, with
ImageMagick, cut to the same 1440 x 860 of the scene's 2048 x 1152 (from 304, 180), so the table's edges stay where the
scene has them, its black lifted to the page's own (#050607), and three lightened a little (`send`, `receive`,
`campaign`); encoded with cwebp -q 74 -m 6 -sharp_yuv.

Their size beside the set (a 14-inch set, 25 pixels to a centimetre): the tray 30 cm wide, the answering machine 25, the
robot 23 tall, the card file 22 wide, the calculator 23 and the radio's cabinet 28, each a real one's size. The
calculator's paper is the exception: 11 cm wide, about twice a real roll, so that what is printed on it can be read.

Terms: the service's own terms of use govern what it generates; the photographs are in the repository for this page on
those terms.

The set's sounds have their own note (`sound/SOURCES.md`), and the commercial's sound and fonts theirs
(`commercial/SOURCES.md`).

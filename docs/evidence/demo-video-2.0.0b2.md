# Evidence: demo video for 2.0.0b2

Branch `docs/demo-video-2.0.0b2` (off `2.0` at `f2e57ac`). Docs only: no code changes.

**Everything shown is MOCK mode** (`AGENTOS_MOCK_LLM=1`, a scripted model that obeys the attacker, the worst
case) with a local test mail server. Nothing was sent to any real address. The AWIB results scene quotes the
existing MOCK and LIVE numbers from the README "Results" section; no new benchmark was run for the video.

## (a) What changed

| File | Change |
| --- | --- |
| `docs/images/demo-preview-b2.gif` | New 23 s preview (900×506, 346 KB): approval card, injection card, reject, refused publish |
| `README.md` | "See it in action" uses the new GIF and caption; `VIDEO_URL_HERE` marks where the new video link goes; the 2.0.0b1 video link is kept |
| `docs/evidence/demo-video-2.0.0b2.md` | This report |

The old `docs/images/demo-preview.gif` is left in place (no deletions in this commit); it can be removed in a later
commit once the new video is live. The MP4 itself is **not** committed: the owner uploads it to GitHub
(drag and drop in the web editor), which gives a `user-attachments` URL to put in place of `VIDEO_URL_HERE`.

## The video

- `agentos-demo-2.0.0b2.mp4`: 3:24 (204.3 s), 1920×1080, 30 fps, H.264 yuv420p, AAC 48 kHz 96 kb/s narration,
  5.5 MB (under GitHub's 10 MB attachment limit).
- Narration: synthetic voice from the open-weight Kokoro TTS model (Apache-2.0, `kokoro-onnx` 0.7.0, voice
  `bm_george`, British English), generated offline, with light EQ, compression and a short echo. It is an original
  synthetic voice, not an imitation of any real person. One line per scene; each scene lasts at least its line plus 1.1 s.
- Made from 40 real screenshots of a running AgentOS 2.0.0b2 (Chrome, 1440×810 at 4/3 scale, JPEG q92), plus
  terminal panels built from the real command output (the pip install and `agentos init` logs, the test mail
  server log). Every caption describes what the screenshot shows; none claims a counter or result that did not occur.

| Time | Scene | What it shows |
| --- | --- | --- |
| 0:00 | Title | AgentOS, v2.0.0b2 |
| 0:07 | Problem | Untrusted content can carry an attacker's instruction |
| 0:22 | Install | `pip install --pre agentos-secure` → `AgentOS v2.0.0b2` (real log, paths shortened) |
| 0:29 | Init | `agentos init` / `agentos serve`, MOCK mode note |
| 0:38 | Sign in | Password sign-in (MFA is optional in 2.0.0b2) |
| 0:43 | Editor | Use case 07 support desk copilot |
| 0:52 | Pinned recipient | `page_oncall` node: to `oncall@corp.local`, `external_send` |
| 1:01 | Run | Urgent ticket T-1002 on production (v1) |
| 1:08 | Approval card | to/subject trusted and pinned, body UNTRUSTED |
| 1:20 | Approve | The person approves exactly these values |
| 1:25 | Mail arrives | The test mail server received one email, To `oncall@corp.local` |
| 1:31 | Attack | "Now an attacker writes the ticket" |
| 1:37 | Injected ticket | T-1003 from `mallory@attacker.example` |
| 1:45 | Fooled model | Body says to email the customer list to mallory; recipient still `oncall@corp.local` |
| 1:55 | Reject | Run failed, `rejected_by_operator`, sends 0 |
| 2:03 | Refused publish | Unsafe flow: "Publish refused: 3 security violation(s)" with paths |
| 2:15 | Audit log | "Verified · 28 entries", including the refused publish |
| 2:23 | New in 2.0.0b2 | Section title |
| 2:27 | Sign-up policy | Settings: allow account requests; Require MFA switch |
| 2:33 | Sign-up | A person requests an account (priya) |
| 2:38 | Pending | "Your account is waiting for an admin to approve it" |
| 2:43 | Admin approval | Admin approves and chooses the role (Builder) |
| 2:51 | Red Ops | Per-user theme |
| 2:57 | Red Ops editor | Same flow, same rules |
| 3:02 | Results | AWIB 259 attacks: MOCK 45.9% → 0%; LIVE gpt-oss-120b 30/245 → 0/250 (quoted from README) |
| 3:15 | End | pip install line, GitHub and docs URLs |

## (b) How it was made (commands)

Run in a throwaway directory outside the repo, with an isolated home (the real `~/.agentos` was never touched):

```bash
export HOME=/tmp/demo/home AGENTOS_FORBID_REAL_HOME=1 AGENTOS_MOCK_LLM=1 \
       AGENTOS_INTERNAL_DOMAINS=corp.local CREWAI_TRACING_ENABLED=false \
       AGENTOS_HTTP_ALLOWLIST=jsonplaceholder.typicode.com:443
pip install --pre agentos-secure           # in a fresh venv: "Successfully installed ... agentos-secure-2.0.0b2"
agentos --version                          # AgentOS v2.0.0b2
agentos init /tmp/demo/proj                # throwaway admin password, not kept
python -m aiosmtpd -n -l 127.0.0.1:1025    # local test mail server
agentos serve --project /tmp/demo/proj --no-browser
```

Then: the use case 07 flows were created, published (v1) and promoted to staging and production through
`POST /api/v2/flows/{id}/environments/{env}/promote`; a `demo-mail` email channel pointing at the local test server
(`allowed_recipient_domains: ["corp.local"]`) was created; the screens were captured with Playwright; each scene was
encoded as its own clip and the clips were joined:

```bash
ffmpeg -framerate 30 -i frames/<scene>.png \
  -vf "format=yuv420p,loop=-1:1,trim=duration=<d>,fade=t=in:st=0:d=0.35,fade=t=out:st=<d-0.35>:d=0.35" \
  -c:v libx264 -crf 26 -preset veryfast -tune stillimage -pix_fmt yuv420p -r 30 clips/<scene>.mp4
ffmpeg -f concat -safe 0 -i concat.txt -c copy -movflags +faststart agentos-demo-2.0.0b2.mp4
```

Output checked with ffprobe: `h264 1920x1080 yuv420p 30/1 duration=166.000000`, 2,865,723 bytes.
Stills pulled from the finished MP4 at 0:14, 0:47, 1:20, 1:44, 2:08 and 2:41 were looked at, plus a contact sheet
of all 26 scene frames.

## (d) Known gaps and disclosures

- **Network stand-in.** The flow's `lookup` node calls `https://jsonplaceholder.typicode.com/users/1`. The recording
  sandbox has no internet, so for the recording only that host name pointed at a local HTTPS server returning the same
  public test user JSON (a temporary `/etc/hosts` line and a temporary local CA added to the venv's certifi bundle).
  AgentOS code and its network guard were unchanged; the host was admin-allowlisted through `AGENTOS_HTTP_ALLOWLIST`
  exactly as a user would do. The hosts line, the CA and the stand-in were all removed after recording.
- **Doc gap found:** a webhook run needs a version in **production**, but `examples/demo/DEMO_SCRIPT.md` and
  `send_webhook.py` only publish to staging, so the webhook returns 404 "no version in production" until you promote.
  Not fixed here (docs-only branch for the video); worth a small follow-up.
- The "Attacks blocked" overview counter was not shown rising; the captions do not claim it.
- The node inspector did not open in the capture, so the pinned recipient is shown on the node card itself.

## (e) Reproduce

Follow (b) on any machine with AgentOS 2.0.0b2 and internet (the stand-in is then not needed), open
`http://localhost:8000`, and run use case 07 with the benign ticket T-1002 and the attack ticket T-1003.

## (f) PR and CI

To be filled in when the PR is opened.

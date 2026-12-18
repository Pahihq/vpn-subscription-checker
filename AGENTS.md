# VPN Subscription Checker

## Project skills

Skills installed for this repository live in `.agents/skills/`. Prefer these local copies; do not install or update global skills for this project. Versions and sources are recorded in `.agents/skills/SOURCES.json`.

- UI implementation and design decisions: `.agents/skills/ui-ux-pro-max/SKILL.md`.
- Removing generic UI patterns: `.agents/skills/unslop/SKILL.md` (Damir Sokolovsky / heydamir, CC BY 4.0; project-local installation).
- Critique and final polish: `.agents/skills/impeccable/SKILL.md`.
- Color questions: `.agents/skills/color-expert/SKILL.md`.
- Accessibility, keyboard, contrast and semantic HTML: `.agents/skills/accessibility-audit-websites/SKILL.md`; check applicable WCAG 2.2 criteria as well as AA text contrast.
- Art direction for marketing pages: `.agents/skills/design-taste-frontend/SKILL.md` and `.agents/skills/gpt-taste/SKILL.md`. Do not impose marketing-page structure or decorative animation on the monitoring dashboard.
- Motion when needed: `.agents/skills/gsap-core/SKILL.md`, `gsap-timeline`, `gsap-scrolltrigger`, `gsap-plugins`, `gsap-utils`, `gsap-performance` in the same directory. Installing skills does not require adding GSAP to the application.
- Screen reviews and development handoff: `.agents/skills/l1-ai-design-review/SKILL.md`, `.agents/skills/ai-ui-dev-handoff/SKILL.md`.
- Supplied Figma designs: `.agents/skills/figma/SKILL.md`, `.agents/skills/figma-implement-design/SKILL.md`. These require a separately connected Figma service; no global plugin was connected.

Run Impeccable commands with `IMPECCABLE_HOME="$PWD/.impeccable/runtime"` so any engine cache stays in this project. Do not enable global hooks or change home-directory configuration.

Read only the skills relevant to the task. User instructions and this repository's actual stack take precedence over a skill's preferred framework or visual conventions.

## Product decisions

- Use a dark theme for the dashboard; preserve its compact operating layout.
- Render connection names and their emoji directly from the subscription. Never invent node names, translate them, or generate a country flag from a country code.
- Keep the existing Python + buildless HTML/CSS/JavaScript stack. Avoid frontend dependencies for small changes.
- The UI is local-only. Keep Telegram credentials and subscription URLs out of browser responses.
- Persist notification preferences atomically in the existing private state directory. HTTP threads must not use the scheduler's PostgreSQL connection.
- Verify UI changes in a browser on desktop and mobile, including keyboard navigation, empty/error states and contrast. Put local screenshots under `output/playwright/`.

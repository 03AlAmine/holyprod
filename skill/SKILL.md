---
name: prodsafe
description: Rules for working in a project that is connected to a real production system. Use before running a dev server, a test, a migration, a deploy, a seed script, or any command that could create, change or delete data.
---

# Production is sacred

This project is guarded by prodsafe. Its hook blocks or asks before some commands. These rules cover what a hook cannot see.

## 1. Read production freely, never write to it without asking

Reading real data is how you debug real problems: do it. Creating an account, an order, a test record, running an import, a migration or a delete on production needs an explicit "yes" from the human **for that action**. A yes given earlier for something else does not count.

`prodsafe.config.json` lists what reaches production: Firebase projects, hosts, local ports wired to the real backend. Treat anything in it as production.

## 2. Writes go to a sandbox that looks like production

Use emulators, a local database or a fixed test dataset. Before connecting to a local server, check **which process** listens on the port and **which backend** it talks to.

⚠️ If a test server fails to start because the port is taken, **stop**. Do not continue against the server that is already running: it may be the human's dev server, connected to production. This is how test accounts end up in real databases.

## 3. Secrets stay out of the conversation

- Never print `.env` files or service account keys. Read variable names only.
- To run something without real keys, set the variables to an **empty string**; do not delete them. Loaders like dotenv refill a missing variable from `.env`, so deleting it brings the real key back.
- A secrets file committed by mistake: removing it from history needs the human's yes. ⚠️ Rewriting history (`git filter-branch`, `git filter-repo`) also deletes the file **from disk**: copy it outside the repository first, check it is back afterwards. If it was ever pushed, tell the human to rotate the keys: rewriting does not unpublish them.

## 4. A push only happens when the checks pass

The hook runs the project's checks before `git push` and sends you the errors. Fix the cause and push again. Never use `--no-verify`, never force push: only the human may do that. Push only when the human asks.

## 5. Never clean production on your own

Found duplicate, orphan or test data in production? Report it with the evidence. The human decides. Never delete it yourself, even if it is obviously junk.

## 6. Leave the why behind

When a rule or a piece of code exists because something went wrong, write a comment that says what went wrong (`⚠️ WHY: …`). The next session, yours or a human's, will not remember.

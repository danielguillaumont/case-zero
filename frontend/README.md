# Deploy root for the Case Zero site

This folder is what the hosting provider builds. The site's source, tests and documentation are in [`../site`](../site/README.md).

`npm run build` installs the site's pinned dependencies, builds it, and copies the result to `dist/`. It stops if a required file is missing or if the bundled Case Zero version differs from the responder in this checkout. `vercel.json` serves `dist/` as plain static files, with headers that stop other sites from framing the page.

Case Zero v2, the SOC simulator that used to live here, is in the git history and in the [v2.0.1 release](https://github.com/danielguillaumont/case-zero/releases/tag/v2.0.1).

# AuthFlowMap

An interactive map of how modern authentication works, one request at a time. It walks through OAuth 2.0 and OIDC, Conditional Access, Microsoft Entra Agent ID, MCP authorization, Work IQ and Foundry IQ, and Global Secure Access with Zero Trust. Each step shows who sends what to whom, what the token contains and who made the decision.

The on-premises perspective covers AD-backed cloud sign-in with PHS, PTA and AD FS, AD-only versus hybrid-joined devices, and Application Proxy bridging cloud MFA to Kerberos. These simulations show which boundary enforces each decision, including direct intranet paths that never invoke cloud Conditional Access.

![A flow tab mid-run: the Agent ID on-behalf-of exchange, with the diagram, the step list and the decoded agent token](docs/screenshot-flow.png)

## Getting started

The public site is published to **[jinssi.github.io/AuthFlowMap](https://jinssi.github.io/AuthFlowMap/)** after changes pass CI on `main`.

You can also open `demonstrator/index.html` in Edge. It's a single file with no dependencies and no network calls, so it works offline. On **Welcome**, follow a browser sign-in from its briefing, or select a message in the code exchange to inspect that step directly. For another walkthrough, choose a flow from the left-hand menu, read the briefing and press **Start**. The full component map is under **Architecture**. Press `?` for the keyboard shortcuts.

The **Theme** menu offers System, Light and Dark. System follows your operating system, including changes while the page is open. An explicit choice is saved in this browser. Both themes use opaque surfaces and higher-contrast text. Links can override the preference with `?theme=light`, `?theme=dark` or `?theme=system` before the `#` route.

### GitHub Pages

Pages serves simulations only. It never needs a tenant, sign-in or credentials; Live mode still requires the local server below. Hash links such as `https://jinssi.github.io/AuthFlowMap/#flow/obo` work directly.

In the repository's **Settings > Pages**, choose **GitHub Actions** as the source. The CI workflow deploys after all checks pass on `main` (push or manual run). Pull requests run checks without deploying. Packaging and deployment run in separate dependent jobs. Only the built `index.html` and a `.nojekyll` marker are uploaded, never server code, provisioning files or `.env`.

### Live mode (optional)

Live mode runs many of the flows against an Entra test tenant you own. It needs PowerShell 7, Node 20 or later, and rights to create app registrations and grant admin consent.

```powershell
pwsh ./provisioning/New-AuthFlowTenant.ps1 -TenantId <tenant-guid>   # creates the apps and writes .env
cd server; npm install; npm start                                      # local server on 127.0.0.1
# open http://localhost:5100 and switch to Live in the top right
```

Use a test tenant. `pwsh ./provisioning/Remove-AuthFlowTenant.ps1 -TenantId <tenant-guid>` removes everything again.

### Development

Edit the files in `demonstrator/src`, then run `npm run build` to rebuild `index.html`. Run `npm install` and `npm ci --prefix server` once. To use the installed Edge on Windows:

```powershell
$env:PLAYWRIGHT_CHANNEL = 'msedge'
npm run test:all
```

CI uses Playwright's Chromium on Linux. What changed between versions is in the [changelog](CHANGELOG.md).

## License

[MIT](LICENSE) © Jinssi

This is an independent educational project. It isn't affiliated with or endorsed by Microsoft. Contoso and every user, app and ID in Simulated mode are fictitious. Microsoft, Entra and related names are trademarks of their owners.

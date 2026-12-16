# Khetem

*Khetem* is ancient Egyptian for seal. [Deutsch](README.de.md)

A small example for one question: **how can a web app work with secrets if its own server might be taken over?**

A browser checks which address a program comes from. It doesn't check whether it's still the right program. Someone who takes over the server can swap it, and the next time you unlock something, the wrong program reads along.

Khetem is a Chrome extension that does two things about that:

1. **It only lets known scripts run.** A signed list with the fingerprints of all scripts sits in a different place, for example on GitHub Pages. The extension checks the signature and tells Chrome to run nothing else.
2. **It keeps the vault.** Your hardware key opens it through WebAuthn PRF. The passkey belongs to the extension, so the web app can't use it. The web app only gets a locked package that it passes on.

This is an example to learn from, not a finished product. It belongs to the concept [The key stays with you](https://theaisecurityarchitect.ai/en/blog/the-key-stays-with-you).

## Try it

You need Node 22 or newer and Chrome 137 or newer.

```bash
npm ci
npm start
```

The command creates fresh keys, signs a list, starts a web app and a second server with the list, and tells you how to load the extension. Then change one character in `example/public/app.js` and reload the page: Chrome no longer runs the script.

## How it works

```text
your computer          signs the list with a key that is on no server
GitHub Pages           hosts example.com.json: fingerprints, expiry, signature
web server             delivers the web app
extension              checks the list, sets the rule, keeps the vault
Chrome                 enforces the rule before a script runs
```

The extension replaces the `Content-Security-Policy` of the web app with one that names every allowed script by its SHA-256 hash. Chrome does the blocking itself, so there's no moment in which a wrong script runs first. Without a valid list the web app doesn't load.

The list can only be replaced by a newer one with the right signature. Someone who takes over the place where it's hosted can withhold it, but not forge it.

## What it helps against, and what not

| The attacker … | Result |
| --- | --- |
| swaps a script on the web server | Chrome doesn't run it |
| adds inline code, event handlers, `data:` scripts, frames or their own policy | doesn't run |
| has planted a service worker before the extension was installed | the extension closes old tabs and removes it |
| hosts an older, changed or foreign list | refused, the last good list counts until it expires |
| lets the web page ask the hardware key for the vault's value | Chrome refuses, the passkey belongs to the extension |
| changes the HTML or CSS, but not the scripts | **not prevented:** the page can look different and lie to you |
| reads what you type into the web app or see there | **not prevented**, the server gets that anyway |
| takes over the extension's store account or your signing key | **not prevented:** they can distribute a wrong version |
| takes over your computer | **not prevented** |

The tests in `test/` play most of these attacks in a real Chrome. The hardware key in the tests is simulated by Chrome.

## With your own domain and GitHub Pages

```bash
npm run seal -- new-key signing.pem      # stays on your computer
npm run seal -- dist --domain example.com --key signing.pem \
  --holder holder-public.pem --out docs/example.com.json
```

1. Give every `<script>` its `integrity` value. The command tells you if one is missing. Inline scripts aren't supported.
2. Publish `docs/` with GitHub Pages, in a repository the web server has no access to.
3. Copy `extension/sites.example.json` to `extension/sites.json` and enter the address of the list and the public key that the command printed.
4. Replace `localhost` in `extension/manifest.json`: in `host_permissions`, in `externally_connectable` and, for the list, in `connect-src`.

For an update, first publish a list that contains both versions (`--also <old folder>`), wait until the extensions have picked it up (they check every 15 minutes), and only then deploy. `holder-public.pem` is the public RSA key of the service that is allowed to open packages.

## A standard is on its way

Ideally, nobody would need an extension for this. Mozilla, Cloudflare and others are working on a standard called **WAICT**, short for Web Application Integrity, Consistency and Transparency. A website publishes the fingerprints of its code in a public log, and the browser refuses code that isn't in there.

| | Khetem | WAICT (draft) |
| --- | --- | --- |
| Who checks | an extension you install | the browser itself |
| Where the fingerprints are | in a signed list | in a public log that anyone can inspect |
| Same version for everyone | not checked | a goal of the draft |
| Available | as an example for Chrome | [early prototype in Firefox Nightly](https://hacks.mozilla.org/2026/05/trustworthy-javascript-for-the-open-web/), has to be switched on |

For Chrome, I found no entry in the [list of features](https://chromestatus.com/features) in December 2026. WAICT has limits too: malicious code that was logged still runs, but it [leaves a trace](https://blog.cloudflare.com/improving-the-trustworthiness-of-javascript-on-the-web/). The drafts are public: [integrity](https://github.com/waict-wg/waict-integrity-spec) and [transparency](https://github.com/waict-wg/waict-transparency-spec).

**Khetem is a bridge until browsers can do this themselves.** The vault with its own passkey is a separate question that WAICT doesn't cover.

## Others who work on this

- [WEBCAT](https://webcat.tech/) goes much further, with a public log of all versions. It supports Firefox and Tor Browser.
- [Code Verify](https://github.com/facebookincubator/meta-code-verify) by Meta checks WhatsApp Web, among others.

## License

Apache-2.0

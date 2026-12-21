# Hash Scout — Identifier & Cracker

A Burp Suite extension that spots hash-like values in requests and responses, unwraps them, and cracks them. 
You can opt for local cracking via wordlist or send them remotely to md5decrypt.net (requires api)

Hash Scout helps you detect, unwrap, and locally crack hashes found in Burp traffic. It recognizes common hash formats, unwraps Base64 and simple composite values such as `user:hash`, flags serialized-data signatures, and can test a detected digest against a local wordlist.

## Screenshots

**Context menu**, triggered from a selection inside a request/response editor. A 3-field composite value gets split and each field is checked against every hash format it could be:

![Hash Scout context-menu dialog analyzing a 3-field composite value](docs/screenshots/context-dialog.png)

**Local crack**, 8 threads working through a 716 MB wordlist:

![Hash Scout finding a match and recovering the password](docs/screenshots/cracked-result.webp)

## How it works

Paste a value into the **Hash Scout** tab, or select text in a Burp request or response and choose **Inspect with Hash Scout**.

Local cracking streams the selected wordlist and uses several CPU threads for larger files.

For a simple salted digest, open **Extra options**, enable **Use a salt**, then choose the salt value, byte order (`salt + candidate` or `candidate + salt`), and encoding (UTF-8 text or hexadecimal bytes). If the analyzed value contains composite fields such as `tenant:hash`, those fields are offered as salt sources alongside manual entry. 


## Prerequisites

- **Burp Suite** (Community or Professional) with the Montoya extension API — 2023.12 or later. Older Burp releases that only support the legacy extender API are not supported.
- **JDK 17 or newer** to build the extension. Burp loads the compiled jar and runs it under whatever JVM Burp itself is using, so your build JDK doesn't need to match Burp's runtime, only meet the minimum version.
- A wordlist of your own, if you want to crack locally — Hash Scout doesn't bundle or download one. [crackstation-human-only.txt](https://crackstation.net/buy-crackstation-wordlist-password-cracking-dictionary.htm) works well as a general-purpose starting point.

No build-time dependency on a live Burp instance; `./gradlew test` runs entirely offline against synthetic fixtures.

## Setup

1. Build the extension:
   ```bash
   ./gradlew clean jar
   ```
   
2. In Burp, open **Extensions > Installed > Add**, choose **Java**, and load `build/libs/hash-scout.jar`.
3. Open the **Hash Scout** tab and choose **Settings**.
4. Select a local wordlist. The path is remembered in the current Burp project.
5. Optional: enter an md5decrypt.net API key. New keys are session-only unless you explicitly choose to store one in the Burp project. Burp project files are not encrypted secret storage.

## License

MIT — see [LICENSE](LICENSE). Use it, fork it, ship it in your own tooling; just keep the copyright notice.

---

Maintained by [Andrei N. / Udhold](https://udhold.com/security-and-osint).

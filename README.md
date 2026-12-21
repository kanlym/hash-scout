# Hash Scout

Hash Scout helps you detect, unwrap, and locally crack hashes found in Burp traffic. It recognizes common hash formats, unwraps Base64 and simple composite values such as `user:hash`, flags serialized-data signatures, and can test a detected digest against a local wordlist.

## How it works

Paste a value into the **Hash Scout** tab, or select text in a Burp request or response and choose **Inspect with Hash Scout**. The extension shows likely formats and lets you choose a detected digest.

Analysis is limited to one 256 KiB selection/value at a time to avoid multiplying memory use when decoding large untrusted responses. This does not limit captured HTTP traffic or wordlist size.

Local cracking streams the selected wordlist and uses several CPU threads for larger files. The progress bar shows scan progress, speed, and an estimated completion time; **Halt** stops the job.

For a simple salted digest, open **Extra options**, enable **Use a salt**, then choose the salt value, byte order (`salt + candidate` or `candidate + salt`), and encoding (UTF-8 text or hexadecimal bytes). If the analyzed value contains composite fields such as `tenant:hash`, those fields are offered as salt sources alongside manual entry. Salted NTLM is intentionally excluded because NTLM has no standard salted form.

When a password is recovered, it appears in a dedicated result field and is copied to the system clipboard automatically. The same complete panel is used in the main Burp tab and in the dialog opened from the request/response context menu.

Online lookup through md5decrypt.net is optional. It only accepts a detected hexadecimal digest and asks for confirmation before sending it. No online request is made unless you click the lookup button and approve the prompt.

## Setup

1. Build the extension with Java 17 or newer:

   ```bash
   ./gradlew clean jar
   ```

2. In Burp, open **Extensions > Installed > Add**, choose **Java**, and load `build/libs/hash-scout.jar`.
3. Open the **Hash Scout** tab and choose **Settings**.
4. Select a local wordlist. The path is remembered in the current Burp project.
5. Optional: enter an md5decrypt.net API key. New keys are session-only unless you explicitly choose to store one in the Burp project. Burp project files are not encrypted secret storage.

Use the extension only on systems and data you are authorized to test. Sending a digest to an online service discloses both the digest and your interest in it to that third party.

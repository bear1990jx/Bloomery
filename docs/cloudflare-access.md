# Cloudflare Access single sign-on

This optional integration signs an Access-authenticated visitor into one existing Bloomery account. Create the Bloomery account before enabling it. Cloudflare Access must protect the entire public hostname and forward the `Cf-Access-Jwt-Assertion` header to Bloomery.

For Docker Compose, pass these environment variables to the Bloomery container, for example through its `env_file`:

```dotenv
BLOOMERY_CLOUDFLARE_ACCESS_ISSUER=https://your-team.cloudflareaccess.com
BLOOMERY_CLOUDFLARE_ACCESS_AUDIENCE=your-access-application-aud-tag
BLOOMERY_CLOUDFLARE_ACCESS_HOST=cycle.example.com
BLOOMERY_CLOUDFLARE_ACCESS_EMAIL=owner@example.com
BLOOMERY_CLOUDFLARE_ACCESS_USERNAME=existing-bloomery-username
```

Find the AUD tag under the application's additional settings in [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/). Use the Access team domain as issuer and the public Bloomery hostname without a scheme or port. Keep that hostname behind Access and avoid exposing the origin port to the internet.

After Google login at Access, the Bloomery app fetches its normal account endpoint and starts a session for the configured username if the signed token has the configured email. The app checks the Access token on subsequent authenticated API calls in that session. Password login still works, including on a separate LAN hostname or address. Signing out of a Cloudflare-backed Bloomery session sends the browser to the Cloudflare Access sign-out page. A valid Access session can automatically sign in again. The app PIN lockout remains independent.

Leaving any of the five settings empty disables SSO. Removing the settings also invalidates sessions created by SSO. This feature does not create accounts or migrate data.

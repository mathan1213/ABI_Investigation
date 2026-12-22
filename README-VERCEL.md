# Hosted ABI

Import this branch into Vercel as a FastAPI project, with the repository root as the project root. The local ABI launcher is separate; do not copy any local database, private directory, credentials, or evidence into Vercel.

Create a Google OAuth web application in a Google Cloud project you control. Set its audience to External and publish it if other Google users should be able to sign in. Register the exact redirect URI `https://YOUR-PRODUCTION-DOMAIN/auth/google/callback`. Add the following Vercel **Production** environment variables before redeploying:

| Variable | Value |
| --- | --- |
| `GOOGLE_CLIENT_ID` | OAuth web client ID |
| `GOOGLE_CLIENT_SECRET` | OAuth web client secret, stored in Vercel, not committed |
| `ABI_PUBLIC_ORIGIN` | Production HTTPS origin only, no path |
| `ABI_ADMIN_EMAIL` | Exact verified Google email of the single administrator |
| `ABI_SESSION_SECRET` | Long random cookie signing secret; generate with `python -c 'import secrets; print(secrets.token_urlsafe(64))'` and store securely |

The landing page is reachable without an account, but analysis routes require sign-in. Google-verified email determines the role server-side; no input or registration form can grant Admin. The exact configured owner can open `/admin`; other verified accounts are Users. Uploads and results are processed per request, not saved. There are no built-in demo samples, demo accounts, or public report archives.

For launch verification, sign in as the administrator and a second verified Google account; confirm only the administrator can open Administration. Also verify the production URL and that signed-out visitors see the sign-in option. The local regression suite in `tests/test_hosted_access.py` mocks the Google callback; it is not a substitute for a live provider sign-in.

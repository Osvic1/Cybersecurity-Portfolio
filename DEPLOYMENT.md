# Deployment

The site runs on [Render](https://render.com) as a Python web service and redeploys on every push to `main`.

## Service settings

| Setting | Value |
| --- | --- |
| Runtime | Python 3.13 (`runtime.txt`) |
| Build command | `pip install -r requirements.txt` |
| Start command | `gunicorn wsgi:app` (also in `Procfile`) |
| Branch | `main` |

## Environment variables

Set these in the service's Environment tab. Never commit a `.env` file.

| Variable | Value |
| --- | --- |
| `SECRET_KEY` | 64 hex characters: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `MAIL_SERVER` | `smtp.gmail.com` |
| `MAIL_PORT` | `587` |
| `MAIL_USE_TLS` | `True` |
| `MAIL_USERNAME` | Gmail address that receives contact form messages |
| `MAIL_PASSWORD` | Gmail app password (needs 2-Step Verification on the account) |
| `GROQ_API_KEY` | Optional, turns on the enquiry desk on the home page |
| `TRUST_PROXY` | `1`, because Render sits in front of the app |

The app refuses to start if `SECRET_KEY` is missing or shorter than 32 characters.

## After a deploy

1. Open the site and pass the entry check.
2. Send a test message through the contact form.
3. Check the response headers with `curl -sI https://timvictor.onrender.com/` (CSP, HSTS and the rest should be present).
4. Confirm `/.well-known/security.txt` loads and its `Expires` date is in the future.

## Troubleshooting

- **App will not start:** read the service logs. A missing `SECRET_KEY` is the usual cause.
- **Contact form says it is offline:** `MAIL_USERNAME` or `MAIL_PASSWORD` is not set.
- **Contact form fails to send:** use a Gmail app password, not the account password.
- **Old styles after a deploy:** static files are cached for a year, so bump the `?v=` value on the CSS and JS links in `templates/base.html` whenever they change.

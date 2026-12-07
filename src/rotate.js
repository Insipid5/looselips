// Rotation checklist: what to do, per provider, after a secret leaked. Redacting a file does
// not un-leak a secret, so this list comes first in every `fix` output.
// Every URL was checked against the provider's own documentation on 2026-12-07
// (see docs/coverage.md, "Rotation links"). Only official pages; no third-party guides.

export const ROTATE = {
  github: {
    name: 'GitHub',
    action: 'delete the token (Settings > Developer settings > Personal access tokens), then create a new one',
    url: 'https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#deleting-a-personal-access-token',
  },
  gitlab: {
    name: 'GitLab',
    action: 'revoke the token (Edit profile > Access > Personal access tokens)',
    url: 'https://docs.gitlab.com/user/profile/personal_access_tokens/#revoke-a-personal-access-token',
  },
  aws: {
    name: 'AWS',
    action: 'deactivate, then delete the access key (IAM > Users > Security credentials), and create a new one',
    url: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/Using_RotateAccessKey.html',
  },
  stripe: {
    name: 'Stripe',
    action: 'rotate the key on the API keys page (choose expiration "Now" if it may be in use by someone else)',
    url: 'https://dashboard.stripe.com/apikeys',
  },
  openai: {
    name: 'OpenAI',
    action: 'delete the key on the API keys page and create a new one',
    url: 'https://platform.openai.com/api-keys',
  },
  anthropic: {
    name: 'Anthropic',
    action: 'delete the key (menu next to the key > Delete API key) and create a new one',
    url: 'https://platform.claude.com/settings/keys',
  },
  slack: {
    name: 'Slack',
    action: 'revoke the token (auth.revoke) and reinstall the app or regenerate it in the app settings',
    url: 'https://docs.slack.dev/reference/methods/auth.revoke',
  },
  google: {
    name: 'Google Cloud',
    action: 'delete the API key (APIs & Services > Credentials) and create a restricted replacement',
    url: 'https://docs.cloud.google.com/api-keys/docs/create-manage-api-keys',
  },
  npm: {
    name: 'npm',
    action: 'delete the token (Access Tokens page, or `npm token delete <id>`)',
    url: 'https://docs.npmjs.com/revoking-access-tokens',
  },
  huggingface: {
    name: 'Hugging Face',
    action: 'delete or refresh the token in Settings > Access Tokens',
    url: 'https://huggingface.co/settings/tokens',
  },
  sendgrid: {
    name: 'SendGrid',
    action: 'delete the key in Settings > API Keys',
    url: 'https://app.sendgrid.com/settings/api_keys',
  },
  twilio: {
    name: 'Twilio',
    action: 'delete the API key (Account settings > API keys & auth tokens)',
    url: 'https://www.twilio.com/docs/iam/api-keys/keys-in-console',
  },
  supabase: {
    name: 'Supabase',
    action: 'create a new secret key, move every service to it, then delete or disable the leaked one',
    url: 'https://supabase.com/docs/guides/security/rotate-leaked-api-keys',
  },
  postgres: {
    name: 'Postgres',
    action: 'change the role password: ALTER ROLE <user> PASSWORD \'...\'; then update every client',
    url: 'https://www.postgresql.org/docs/current/sql-alterrole.html',
  },
  mysql: {
    name: 'MySQL',
    action: 'change the password: ALTER USER <user> IDENTIFIED BY \'...\'; then update every client',
    url: 'https://dev.mysql.com/doc/refman/8.4/en/alter-user.html',
  },
};

const GENERIC = {
  name: null,
  action: 'revoke or change it where it was issued (looselips cannot tell which service it belongs to)',
  url: null,
};

const KEY_TOKEN = {
  name: null,
  action: 'treat the key as public: replace it and remove the old public key everywhere it is trusted',
  url: null,
};

const JWT = {
  name: null,
  action: 'a signed token: let it expire or rotate the signing secret of the service that issued it',
  url: null,
};

/** Rotation advice for one finding: {name, action, url}. Never contains the secret. */
export function rotationFor(finding) {
  const p = finding.provider;
  if (p && ROTATE[p]) return ROTATE[p];
  if (/^sbp_/.test(finding.masked || '')) return { ...ROTATE.supabase, action: 'delete the personal access token on the Access Tokens page', url: 'https://supabase.com/dashboard/account/tokens' };
  if (p === 'ssh-pgp') return KEY_TOKEN;
  if (p === 'jwt') return JWT;
  return GENERIC;
}

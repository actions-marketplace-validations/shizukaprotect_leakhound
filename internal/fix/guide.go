// Package fix turns findings into a plan: what leaked, where it is, and what to do about it, the
// most urgent first. It only reads; nothing is revoked or changed.
package fix

// guide says how to make a provider's key useless.
type guide struct {
	how string // completes "Revoke it: "
	url string // the provider's own instructions
}

const githubDocs = "https://docs.github.com/en/"

// Every page below was looked up in the provider's documentation on 2027-01-01. They are pages
// that explain the steps, not the settings themselves, since those move and need a login.
var (
	githubPAT = guide{"GitHub > Settings > Developer settings > Personal access tokens, delete it",
		githubDocs + "authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens"}
	awsKey = guide{"AWS IAM > Users > Security credentials, deactivate the access key, then delete it",
		"https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html"}
	cloudflareToken = guide{"Cloudflare > My Profile > API Tokens, roll or delete it",
		"https://developers.cloudflare.com/cloudflare-one/applications/casb/troubleshooting/troubleshoot-compute-accounts"}
	vercelToken = guide{"Vercel > Account Tokens, delete it",
		"https://vercel.com/docs/accounts/access-tokens"}
	claudeKey = guide{"Claude Console > API keys, delete it (an admin key: Admin keys)",
		"https://support.claude.com/en/articles/8384961-what-should-i-do-if-i-suspect-my-api-key-has-been-compromised"}
)

var guides = map[string]guide{
	"github-pat":              githubPAT,
	"github-fine-grained-pat": githubPAT,
	"github-token": {"revoke it with GitHub's credential revocation API, or in the settings of the app it belongs to",
		githubDocs + "rest/credentials/revoke"},
	"gitlab-pat":            {"GitLab > Edit profile > personal access tokens, revoke it", "https://docs.gitlab.com/user/profile/personal_access_tokens/"},
	"aws-access-key-id":     awsKey,
	"aws-secret-access-key": awsKey,
	"google-api-key": {"Google Cloud console > APIs & Services > Credentials, rotate or delete the key",
		"https://docs.cloud.google.com/docs/security/compromised-credentials"},
	"slack-token":         {"call Slack's auth.revoke method with it", "https://docs.slack.dev/security/"},
	"discord-webhook":     {"Discord > Server Settings > Integrations > Webhooks, delete it", "https://support.discord.com/hc/en-us/articles/360045093012-Server-Integrations-Page"},
	"stripe-secret-key":   {"Stripe Dashboard > Developers > API keys, rotate the key and let the old one expire now", "https://support.stripe.com/questions/protecting-against-compromised-api-keys"},
	"openai-api-key":      {"OpenAI platform > API keys, delete it", "https://help.openai.com/en/articles/9047852-how-can-i-delete-my-api-key"},
	"anthropic-api-key":   claudeKey,
	"anthropic-admin-key": claudeKey,
	"npm-token":           {"npm > Access Tokens, delete it, or run npm token revoke", "https://docs.npmjs.com/revoking-access-tokens/"},
	"pypi-token":          {"PyPI > Account settings > API tokens, remove it", "https://docs.pypi.org/publishing/troubleshooting/"},
	"sendgrid-api-key":    {"SendGrid > Settings > API Keys, delete it", "https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys"},
	"twilio-api-key":      {"Twilio Console > Account > API keys & tokens, delete it", "https://help.twilio.com/articles/9318455807771-API-Keys-and-How-to-Change-Them"},
	"telegram-bot-token":  {"ask @BotFather in Telegram to revoke the bot's token", "https://core.telegram.org/bots/tutorial"},
	"digitalocean-pat":    {"DigitalOcean control panel > API, delete it from the list of tokens", "https://docs.digitalocean.com/reference/api/create-personal-access-token/"},
	"huggingface-token":   {"Hugging Face > Settings > Access Tokens, delete it", "https://huggingface.co/docs/hub/security-tokens"},
	"docker-hub-pat":      {"Docker > Account settings > Personal access tokens, delete it", "https://docs.docker.com/security/access-tokens/personal-access-tokens/"},

	"cloudflare-api-key":    cloudflareToken,
	"cloudflare-user-token": cloudflareToken,
	"vercel-personal-token": vercelToken,
	"vercel-api-token":      vercelToken,
}

// rewriteHistory explains how to take something out of a repository's history.
const rewriteHistory = githubDocs + "authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository"

// chosen lists the rules whose values are not a provider's: nobody can say from the value where
// it has to be changed.
var chosen = map[string]bool{
	"generic-secret": true, "ml-secret": true, "url-credentials": true, "sql-password": true, "sql-password-quoted": true,
	"basic-auth-header": true, "bearer-token-header": true, "curl-user-password": true, "ntlm-authenticate": true, "jwt": true,
}

// keyPairs lists the rules that find one half of a key pair.
var keyPairs = map[string]bool{"private-key": true, "putty-private-key": true, "wireguard-private-key": true, "private-key-file": true}

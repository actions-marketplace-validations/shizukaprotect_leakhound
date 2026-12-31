package rules_test

import (
	"slices"
	"testing"

	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func TestHostingAndPaymentProviders(t *testing.T) {
	const hex = "0123456789abcdef"
	a := td.Alnum
	uuid := td.J(td.Rand(300, 8, hex), "-", td.Rand(301, 4, hex), "-", td.Rand(302, 4, hex), "-", td.Rand(303, 4, hex), "-", td.Rand(304, 12, hex))
	for line, id := range map[string]string{
		"ELEVENLABS_API_KEY=" + td.J("sk", "_", td.Rand(310, 48, hex)):      "elevenlabs-api-key",
		"VERCEL_TOKEN=" + td.J("vc", "p_", td.Rand(311, 56, a)):             "vercel-personal-token",
		"VERCEL_TOKEN=" + td.Rand(312, 24, a):                               "vercel-api-token",
		`MISTRAL_API_KEY="` + td.Rand(313, 32, a) + `"`:                     "mistral-api-key",
		"COHERE_API_KEY=" + td.Rand(314, 40, a):                             "cohere-api-key",
		"DEEPSEEK_API_KEY=" + td.J("sk", "-", td.Rand(315, 32, hex)):        "deepseek-api-key",
		"UPSTASH_REDIS_REST_TOKEN=" + td.J("AX", td.Rand(316, 54, a), "=="): "upstash-rest-token",
		"RAILWAY_TOKEN=" + uuid:                                             "railway-token",
		"IYZICO_SECRET_KEY=" + td.Rand(317, 32, a):                          "iyzico-api-key",
		"iyzipay.apiKey = '" + td.Rand(318, 32, a) + "'":                    "iyzico-api-key",
		"IYZIPAY_API_KEY=" + td.J("sand", "box-", td.Rand(319, 32, a)):      "iyzico-sandbox-key",
		"$merchant_salt = '" + td.Rand(320, 16, a) + "';":                   "paytr-merchant-key",
		"PAYTR_MERCHANT_KEY=" + td.Rand(321, 16, a):                         "paytr-merchant-key",
	} {
		if got := find(line); !slices.Contains(got, id) {
			t.Errorf("%s: not found in %q (got %v)", id, line, got)
		}
	}
	for _, line := range []string{
		"vercel_commit = " + td.Rand(330, 24, hex),
		"mistral_sha = " + td.Rand(331, 32, hex), "cohere_commit = " + td.Rand(332, 40, hex),
		"RAILWAY_PROJECT_ID=" + uuid, "RAILWAY_SERVICE_ID=" + uuid,
		"UPSTASH_REDIS_REST_URL=https://" + td.Rand(333, 40, "abcdefghijk0123456789") + ".upstash.io",
		"static int vci_transport_recv_dgram_callback_with_a_very_long_name_xy_z(void)",
		"merchantSalt: configMerchantSalt,", "$merchant_salt = 'ZZZZZZZZZZZZZZ';", "$merchant_key = 'YYYYYYYYYYYYYY';",
		"vercel: enableVercelAnalyticsNow,", "deepseek: \"deepseek-chat\"", "IYZICO_API_KEY=your-api-key",
	} {
		for _, id := range find(line) {
			if id != "generic-secret" {
				t.Errorf("%s: false positive in %q", id, line)
			}
		}
	}
}

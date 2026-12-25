package main

import (
	"slices"
	"strings"
)

// plugins are those whose every rule is about security.
var plugins = []string{"security/", "no-unsanitized/", "no-secrets/", "@microsoft/sdl/", "security-node/", "xss/"}

// rules are the rules about security, and their CWE where a publisher gives one:
//   - `sonarjs/`: the rules that SonarSource classifies as vulnerabilities (api/rules/search), with the CWEs it gives them;
//   - `security/`, `eval`, and what writes HTML: the CWE of Semgrep's rule for the same thing;
//   - backtracking: the CWE SonarSource gives `slow-regex`.
//
// A rule of a plugin above is read also when it is not here.
var rules = map[string][]int{
	"no-eval": {95}, "no-implied-eval": {95}, "no-new-func": {95}, "no-script-url": {79}, "@typescript-eslint/no-implied-eval": {95},

	"security/detect-buffer-noassert":                {119},
	"security/detect-child-process":                  {78},
	"security/detect-disable-mustache-escape":        {116},
	"security/detect-eval-with-expression":           {95},
	"security/detect-no-csrf-before-method-override": {352},
	"security/detect-non-literal-fs-filename":        {22},
	"security/detect-non-literal-regexp":             {1333},
	"security/detect-non-literal-require":            {95},
	"security/detect-pseudoRandomBytes":              {338},
	"security/detect-unsafe-regex":                   {1333},

	"no-unsanitized/method": {79}, "no-unsanitized/property": {79},
	"no-secrets/no-secrets": {798}, "no-secrets/no-pattern-match": {798},
	"@microsoft/sdl/no-inner-html": {79}, "@microsoft/sdl/no-document-write": {79}, "@microsoft/sdl/no-html-method": {79},
	"@microsoft/sdl/no-insecure-random": {338},

	"react/no-danger": {79}, "react/jsx-no-script-url": {79}, "react/jsx-no-target-blank": {1022}, "react/iframe-missing-sandbox": nil,
	"react-dom/no-dangerously-set-innerhtml": {79}, "react-dom/no-script-url": {79}, "react-dom/no-unsafe-target-blank": {1022},
	"react-dom/no-missing-iframe-sandbox": nil, "react-dom/no-unsafe-iframe-sandbox": nil,
	"vue/no-v-html": {79}, "vue/no-template-target-blank": {1022},
	"svelte/no-at-html-tags": {79}, "svelte/no-target-blank": {1022},
	"solid/no-innerhtml": {79}, "solid/jsx-no-script-url": {79},
	"regexp/no-super-linear-backtracking": {1333},

	"sonarjs/aws-apigateway-public-api":           {306},
	"sonarjs/aws-ec2-rds-dms-public":              {284, 668, 732, 1327},
	"sonarjs/aws-ec2-unencrypted-ebs-volume":      {311},
	"sonarjs/aws-efs-unencrypted":                 {311},
	"sonarjs/aws-iam-all-privileges":              {284, 732},
	"sonarjs/aws-iam-all-resources-accessible":    {284, 732},
	"sonarjs/aws-iam-privilege-escalation":        {269},
	"sonarjs/aws-iam-public-access":               {284, 732},
	"sonarjs/aws-opensearchservice-domain":        {311},
	"sonarjs/aws-rds-unencrypted-databases":       {311},
	"sonarjs/aws-restricted-ip-admin-access":      {284},
	"sonarjs/aws-s3-bucket-granted-access":        {284, 732},
	"sonarjs/aws-s3-bucket-insecure-http":         {319},
	"sonarjs/aws-s3-bucket-public-access":         {284, 732},
	"sonarjs/aws-s3-bucket-versioning":            {16},
	"sonarjs/aws-sagemaker-unencrypted-notebook":  {312},
	"sonarjs/aws-sns-unencrypted-topics":          {311},
	"sonarjs/aws-sqs-unencrypted-queue":           {311},
	"sonarjs/code-eval":                           {95, 470},
	"sonarjs/confidential-information-logging":    {532},
	"sonarjs/content-length":                      {400, 770},
	"sonarjs/content-security-policy":             {79},
	"sonarjs/cookie-no-httponly":                  {1004},
	"sonarjs/cors":                                {346, 942},
	"sonarjs/csrf":                                {352},
	"sonarjs/disabled-auto-escaping":              {79},
	"sonarjs/disabled-resource-integrity":         {353},
	"sonarjs/dompurify-unsafe-config":             {79, 183},
	"sonarjs/dynamically-constructed-templates":   {20},
	"sonarjs/encryption-secure-mode":              {327, 780},
	"sonarjs/file-permissions":                    {266, 732},
	"sonarjs/file-uploads":                        {400, 434},
	"sonarjs/frame-ancestors":                     {451},
	"sonarjs/hardcoded-secret-signatures":         {259, 798},
	"sonarjs/hashing":                             {1240},
	"sonarjs/hidden-files":                        {538},
	"sonarjs/insecure-cookie":                     {311, 315, 614},
	"sonarjs/insecure-jwt-token":                  {347},
	"sonarjs/link-with-target-blank":              {1022},
	"sonarjs/no-angular-bypass-sanitization":      {79},
	"sonarjs/no-clear-text-protocols":             {200, 319},
	"sonarjs/no-hardcoded-passwords":              {259, 798},
	"sonarjs/no-hardcoded-secrets":                {798},
	"sonarjs/no-intrusive-permissions":            {250, 359},
	"sonarjs/no-ip-forward":                       {200, 359},
	"sonarjs/no-mime-sniff":                       {79, 436},
	"sonarjs/no-mixed-content":                    {311, 319, 693},
	"sonarjs/no-os-command-from-path":             {426, 427},
	"sonarjs/no-referrer-policy":                  {200},
	"sonarjs/no-session-cookies-on-static-assets": {16, 668},
	"sonarjs/no-weak-cipher":                      {326, 327},
	"sonarjs/no-weak-keys":                        {326},
	"sonarjs/os-command":                          {78},
	"sonarjs/post-message":                        {345},
	"sonarjs/production-debug":                    {215, 489},
	"sonarjs/pseudo-random":                       {326, 330, 338, 1241},
	"sonarjs/publicly-writable-directories":       {377, 379},
	"sonarjs/review-blockchain-mnemonic":          {259, 798},
	"sonarjs/session-regeneration":                {384},
	"sonarjs/slow-regex":                          {1333},
	"sonarjs/sql-queries":                         {89, 943},
	"sonarjs/strict-transport-security":           {319, 693},
	"sonarjs/unverified-certificate":              {295},
	"sonarjs/unverified-hostname":                 {297},
	"sonarjs/weak-ssl":                            {295, 326, 327},
	"sonarjs/web-sql-database":                    {},
	"sonarjs/x-powered-by":                        {200},
	"sonarjs/xml-parser-xxe":                      {611, 827},
}

// security says whether a rule is about security, and its CWEs.
func security(rule string) ([]int, bool) {
	if cwes, ok := rules[rule]; ok {
		return cwes, true
	}
	return nil, slices.ContainsFunc(plugins, func(prefix string) bool { return strings.HasPrefix(rule, prefix) })
}

// isSecret: the rule finds a credential in the code.
func isSecret(rule string, cwes []int) bool {
	return strings.HasPrefix(rule, "no-secrets/") || slices.Contains(cwes, 798)
}

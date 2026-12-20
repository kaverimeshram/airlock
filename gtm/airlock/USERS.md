# airlock: who uses it

People first, segments second. Every person is a URL to their profile or a post of theirs.

## Named people

- https://x.com/ndgmlondon: reviews MCP servers for a living and posts the failure mode Airlock closes: a poisoned support ticket or supplier PDF that steers a write tool holding a database credential.
- https://x.com/Rahmancrypt_: built Ward, a deterministic pre-signature check for agents that pay, after asking what happens "the day a webpage tells that agent to pay a stranger".
- https://x.com/SolRishu: built SignScope, a transaction firewall between an AI payment agent and a hardware signer, tested on a hidden-instruction invoice.
- https://x.com/agentreins: mapped 22 agent-security launches into 8 layers and concluded the market moved from output guardrails to stopping actions before they execute.
- https://x.com/Ken_LinkWell: writes buyer-facing guidance for agents that read invoices and mail, and names the read-plus-send pairing as the whole risk.
- https://x.com/CinderSecurity: warns operators that a hidden line in an invoice email can redirect a payment and tells them to keep agents from sending or paying unattended.
- https://github.com/ArangoGutierrez: maintains the Agent Identity Protocol proxy for MCP, built on the premise that the defense layer must sit outside the model.
- https://github.com/yajasmalhotra: maintains Arbiter, deterministic tool-call guardrails over Open Policy Agent, for teams that want rules the model cannot argue with.

## Segments

### Platform engineers shipping MCP-connected agents
size: 306 MCP servers scanned in one public audit, 10% with critical findings https://news.ycombinator.com/item?id=46872194
reach: https://www.reddit.com/r/AI_Agents/ and https://news.ycombinator.com/show
today: wrap each tool in an allow-list or OPA rule and send anything money-shaped to a human click

### Finance and accounts-payable automation teams
size: 22 agent-security products competing for the pre-execution authorization layer in one Product Hunt batch https://x.com/agentreins/status/2119517854878113907
reach: https://x.com/Ken_LinkWell and https://x.com/CinderSecurity audiences
today: let the agent draft, require a human to approve every payment, and re-read the invoice by eye

### Fintech teams red-teaming their agents
size: 93,547 tests in a single scan of one fintech's agents, 15 vulnerabilities, 10 of them MCP indirect prompt injection https://x.com/Aktodotio/status/2134302740797100122
reach: https://x.com/Aktodotio
today: run a red-team scan after each prompt change and patch findings one tool at a time

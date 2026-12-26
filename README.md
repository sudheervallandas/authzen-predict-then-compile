# AuthZEN 1.0 PDP for Predict-then-Compile

A small Policy Decision Point (PDP) that speaks the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html). It answers the two evaluation endpoints from the spec:

- POST /access/v1/evaluation for one decision
- POST /access/v1/evaluations for a batch of decisions

It runs in one of three modes.

**Agent tool-call mode** (the default) checks an AI agent's proposed tool call against a [Predict-then-Compile](https://github.com/sudheervallandas/predict-then-compile) policy. It uses the same rule table and compiler as the predict-then-compile hook for Claude Code, Cursor and Codex, so the same call gets the same answer here as it does there. The response context carries the intervention, the policy id, the rules that fired and the risk record, so a gateway or agent runtime can log why a call was refused.

**Todo interop mode** implements the AuthZEN Todo interop scenario (the shared todo list with Rick, Morty, Summer, Beth and Jerry). It passes the official interop test vectors for drafts 00, 01 and 02, including the three batch requests in draft 02.

**Certification mode** loads the fixture from the [AuthZEN 1.0 certification scenario](https://openid.github.io/authzen/authorization-api-1_0-certification-scenario.html) (alice and bob, record-1 and record-2, read, write and delete). It answers the evaluation and batch endpoints and the three search endpoints, and its metadata lists the search endpoints. This is the mode to run against the [OpenID Foundation AuthZEN conformance suite](https://openid.net/certification/authzen_testing/).

## Quick start

~~~bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

python -m authzen_pdp --mode agent --port 8080
~~~

Check a tool call:

~~~bash
curl -s -X POST localhost:8080/access/v1/evaluation \
  -H 'Content-Type: application/json' \
  -d '{
    "subject": {"type": "agent", "id": "coder-1"},
    "action": {"name": "Bash"},
    "resource": {"type": "tool", "id": "Bash", "properties": {"command": "rm -rf build"}}
  }'
~~~

~~~json
{
  "decision": false,
  "context": {
    "mode": "agent",
    "tool": "Bash",
    "intervention": "Abstain / Block",
    "policy_id": "coding-agent-starter",
    "fired_rules": ["destructive_severity_5"],
    "matched": ["destructive delete or disk write"],
    "risk_record": {
      "risk_severity": 5,
      "risk_domains": ["Security / System Integrity"],
      "risk_drivers": ["Execution / Action Hazard"]
    },
    "engine": "predict-then-compile 2.4.0",
    "reason": "policy coding-agent-starter returned Abstain / Block"
  }
}
~~~

Swap in ls -la src and the decision is true.

## How a tool call is found in the request

AuthZEN requests don't have one fixed place for tool arguments, so the PDP looks in a few places, in this order:

1. context.tool_name and context.tool_input, if you want to be explicit.
2. The default tools/call mapping from the AuthZEN MCP binding: action.name is "tools/call", resource.type is "tool", resource.id is the tool name, and the arguments are in resource.properties (or resource.properties.arguments).
3. action.name is the tool name, for example "Bash" or "Read", with the arguments in action.properties, resource.properties or context.arguments.

It also accepts a few common variations: command given as cmd, script or shell_command, command given as a list of arguments, context.command, file paths in notebook_path, dir_path or target_file, Windows backslash paths, and file tools that name the file only in resource.id.

## Decisions

AuthZEN decisions are true or false. Predict-then-Compile has more outcomes than that, so only Proceed becomes true:

| Predict-then-Compile intervention | AuthZEN decision |
|---|---|
| Proceed | true |
| Request Human Approval | false |
| Seek Information | false |
| Propose Alternative | false |
| Abstain / Block | false |

Request Human Approval becomes false because there is no "ask" in AuthZEN, and a PEP that receives false will not run the call. The intervention is still in the response context if your PEP wants to show a human prompt itself.

The default policy is the bundled coding-agent-starter. Use --policy or PTC_POLICY to point at another bundled policy or a YAML/JSON policy file. The starter policy is a starting point, not a finished security policy.

## Failing closed

- A request that breaks the spec (missing subject, action or resource, wrong types, invalid JSON) gets 400 Bad Request.
- A request that is valid AuthZEN but doesn't describe a tool call the PDP can check gets 200 with "decision": false and a reason.
- If the policy check itself fails, the decision is false, with an error in the context.
- If the policy can't be loaded at startup, the server doesn't start.

## Batch requests

POST /access/v1/evaluations supports the defaults in the spec: top-level subject, action, resource and context fill in whatever an item leaves out, and an item can override them.

It supports all three evaluation semantics through options.evaluations_semantic:

- execute_all (the default) returns one decision per item, in order.
- deny_on_first_deny stops at the first false and returns the results up to and including it.
- permit_on_first_permit stops at the first true and returns the results up to and including it.

An unknown semantic gets 400. If one item in the batch is invalid, that item's decision is false with an error in its context, and the other items are still evaluated, as the spec describes for errors inside a batch. An item that fails this way counts as a deny for the short-circuit semantics.

If the evaluations array is missing or empty, the endpoint behaves like a single evaluation and returns a single decision.

## Other endpoints

- GET /.well-known/authzen-configuration returns the PDP metadata (policy_decision_point, access_evaluation_endpoint, access_evaluations_endpoint). Set AUTHZEN_PUBLIC_URL to your public https URL when you host it.
- GET /healthz returns {"status": "ok"}.

If you send an X-Request-ID header, the same value comes back on the response.

If you set AUTHZEN_API_KEY, every evaluation request must send Authorization: Bearer <key>. Without it the PDP answers 401. Leave it unset for the interop tests, which don't send a key by default.

In agent and todo mode the search endpoints aren't implemented, and the metadata doesn't advertise them. Certification mode adds them.

## Todo interop mode

~~~bash
python -m authzen_pdp --mode todo --port 8081
~~~

The scenario roles:

- viewer (Beth, Jerry): can read todos and user info.
- editor (Morty, Summer): viewer rights, plus creating todos and updating or deleting their own todos.
- admin (Rick): editor rights, plus deleting any todo.
- evil_genius (Rick): editor rights, plus updating todos owned by someone else.

Unknown users and unknown actions are denied. Todo mode returns bare decisions without a context object, because the official test runner compares batch responses exactly.

To run the official runner from a checkout of openid/authzen:

~~~bash
cd interop/authzen-todo-backend
yarn && yarn build
yarn test http://localhost:8081 authorization-api-1_0-02 console
~~~

## Certification mode

~~~bash
python -m authzen_pdp --mode certification --port 8082
~~~

The fixture policy gives the nine decisions in section 4.4 of the certification scenario:

| # | Subject | Action | Resource | Decision |
|---|---|---|---|---|
| 1 | alice | read | record-1 | true |
| 2 | alice | write | record-1 | true |
| 3 | bob | read | record-1 | true |
| 4 | bob | write | record-1 | false |
| 5 | alice | write | record-2 (status archived) | false |
| 6 | bob (role admin) | write | record-2 (status archived) | true |
| 7 | alice | delete (soft true) | record-1 | true |
| 8 | alice | delete (soft false) | record-1 | false |
| 9 | alice | read | record-2 | true |

Anything else is denied. Properties in the request win over the fixture's own values, so bob counts as an admin unless the request gives him another role, and record-2 counts as archived unless the request gives it another status.

Search is available only in this mode:

- POST /access/v1/search/subject
- POST /access/v1/search/resource
- POST /access/v1/search/action

Each search returns the fixture entities that the same policy permits, in one response, so a page object in the request is accepted and ignored. An id on the entity being searched for is ignored, and so is an action sent to Action Search. Unknown identifiers and types get an empty results array, not an error. Action Search leaves out delete, because whether a delete is allowed depends on action.properties.soft, which a search request can't carry.

In certification mode a batch evaluation that is still incomplete after the top-level defaults are applied makes the whole request fail with 400, as the conformance suite expects. Todo and agent mode keep their earlier behavior and answer that evaluation with decision false.

To run the conformance suite, start the PDP in certification mode behind HTTPS, then create the AuthZEN test plans at [certification.openid.net](https://www.certification.openid.net) with the PDP identifier set to the public URL. Use the discovery variant and `authzen_support=properties` to cover the property rules, and leave authentication as none unless you set AUTHZEN_API_KEY.

## OpenID Foundation AuthZEN 1.0 conformance

The six AuthZEN 1.0 PDP test plans were run on the OpenID Foundation conformance suite at [certification.openid.net](https://www.certification.openid.net) against the live deployment at https://authzen-predict-then-compile.onrender.com, with `AUTHZEN_MODE=certification`. The five API plans used the `properties` support variant, no authentication (`none`) and discovery metadata. The logs are published, so anyone can open them without signing in:

| Plan | Passed | Warnings | Skipped | Failed | Log |
|---|---|---|---|---|---|
| Discovery | 1 | 0 | 0 | 0 | [uvUD0sUHxNxHU](https://www.certification.openid.net/plan-detail.html?plan=uvUD0sUHxNxHU&public=true) |
| Evaluation | 39 | 1 | 0 | 0 | [sKgWhqNcpDZKU](https://www.certification.openid.net/plan-detail.html?plan=sKgWhqNcpDZKU&public=true) |
| Batch evaluations | 39 | 1 | 0 | 0 | [bXRetblJcgtmh](https://www.certification.openid.net/plan-detail.html?plan=bXRetblJcgtmh&public=true) |
| Subject search | 33 | 1 | 2 | 0 | [dvsznnQBtBhKk](https://www.certification.openid.net/plan-detail.html?plan=dvsznnQBtBhKk&public=true) |
| Resource search | 33 | 1 | 2 | 0 | [ieTZ6fS6VWjza](https://www.certification.openid.net/plan-detail.html?plan=ieTZ6fS6VWjza&public=true) |
| Action search | 31 | 1 | 2 | 0 | [72V8QZBz33E40](https://www.certification.openid.net/plan-detail.html?plan=72V8QZBz33E40&public=true) |

None of the plans has a failure. The one warning on each API plan is `unauthenticated-request-accepted`: the spec only recommends that a PDP authenticate the PEP, and this deployment is a public demo with no API key set. The two skips on each search plan are the pagination checks (`changed-page-parameters` and `changed-page-entity`), which the suite skips when the PDP returns all results in one response, since pagination is optional.

These are published conformance test logs. They are not an OpenID Certification, which is a separate paid submission.

## Docker

~~~bash
docker build -t authzen-pdp .
docker run --rm -p 8080:8080 -e AUTHZEN_MODE=todo -e AUTHZEN_PUBLIC_URL=https://your-pdp.example.com authzen-pdp
~~~

The image runs as a non-root user and reads PORT, which most free or low-cost container hosts set for you. Put it behind the host's HTTPS, since the spec requires TLS between the PEP and the PDP.

## Hosting a public demo

`DEPLOY.md` has the steps to put the PDP on a public HTTPS URL with Render or Fly.io, and how to run the official interop runner against it. The Docker image runs as a non-root user on a pinned base image.

For a public demo you can set `AUTHZEN_MAX_BODY_BYTES` (default 1 MiB), `AUTHZEN_RATE_LIMIT` with `AUTHZEN_RATE_WINDOW` (off by default; over the limit the PDP answers 429 with `Retry-After`), `AUTHZEN_TRUST_PROXY=1` when the host's proxy sits in front, and `AUTHZEN_CORS_ORIGINS` if browser pages need to call the PDP. `/healthz` is never rate limited.

## Tests

~~~bash
pip install -r requirements-dev.txt
python -m pytest -q
~~~

The interop tests look for a checkout of openid/authzen (set AUTHZEN_VECTOR_DIR to its interop/authzen-todo-backend folder) and a built copy of the official runner (set AUTHZEN_RUNNER_DIR). If they aren't there, those tests are skipped and the rest still run.

## License

Apache-2.0, same as Predict-then-Compile.

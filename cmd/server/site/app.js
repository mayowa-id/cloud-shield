"use strict";

const scenarios = {
  safe: ["Normal web app", "A web app with standard container settings and TCP port 8080."],
  privileged: ["Privileged container", "The same app requests privileged access to the host."],
  vpn: ["Possible VPN", "The app declares VPN as its purpose and exposes UDP port 1194."],
  "port-only": ["VPN port only", "The app exposes UDP port 1194 and still declares itself a web app."],
};

const outcomes = {
  ALLOW: ["allow", "Simulated startup proceeds."],
  DENY: ["deny", "Simulated startup is blocked."],
  REVIEW: ["review", "Simulated startup is held for review."],
};

const byId = (id) => document.getElementById(id);
const scenarioButtons = [...byId("scenarios").querySelectorAll("button")];
const decision = byId("decision");
const outcome = byId("outcome");
const reason = byId("reason");
const findings = byId("findings");
const configuration = byId("configuration").querySelector("code");
const policyVersion = byId("policy-version");
const workspace = byId("workspace");
let selected = "safe";
let request;

async function run(id) {
  selected = id;
  request?.abort();
  const current = new AbortController();
  request = current;
  const [title, summary] = scenarios[id];
  byId("scenario-name").textContent = title;
  byId("scenario-summary").textContent = summary;
  for (const button of scenarioButtons) {
    button.setAttribute("aria-pressed", String(button.dataset.scenario === id));
  }
  workspace.setAttribute("aria-busy", "true");
  decision.dataset.tone = "neutral";
  decision.textContent = "Evaluating";
  outcome.textContent = "Checking this workload…";
  reason.textContent = "";
  findings.replaceChildren();
  policyVersion.textContent = "";
  configuration.textContent = "Loading example…";

  try {
    const response = await fetch("/api/demo/" + id, {signal: current.signal});
    if (!response.ok) throw new Error("Evaluation unavailable");
    const {workload, result} = await response.json();
    if (current !== request) return;
    const [tone, message] = outcomes[result.decision];
    decision.dataset.tone = tone;
    decision.textContent = result.decision;
    outcome.textContent = message;
    reason.textContent = result.reason;
    policyVersion.textContent = result.policy_version;
    configuration.textContent = JSON.stringify(workload, null, 2);
    for (const finding of result.findings) {
      const item = document.createElement("li");
      const rule = document.createElement("code");
      rule.textContent = finding.rule_id;
      item.append(rule, document.createTextNode(finding.reason));
      findings.append(item);
    }
  } catch {
    if (current !== request) return;
    decision.dataset.tone = "neutral";
    decision.textContent = "Unavailable";
    outcome.textContent = "The evaluation did not complete.";
    reason.textContent = "Select Run again to retry.";
    configuration.textContent = "Configuration unavailable.";
  } finally {
    if (current === request) workspace.setAttribute("aria-busy", "false");
  }
}

for (const button of scenarioButtons) {
  button.addEventListener("click", () => run(button.dataset.scenario));
}
byId("run").addEventListener("click", () => run(selected));
byId("copy").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  const command = byId("test-command");
  try {
    await navigator.clipboard.writeText(command.textContent);
    button.textContent = "Copied";
  } catch {
    const selection = window.getSelection();
    if (selection) {
      const range = document.createRange();
      range.selectNodeContents(command);
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = "Selected";
    }
  }
});

run(selected);

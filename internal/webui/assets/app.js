"use strict";

const byId = id => document.getElementById(id);
const tabs = Array.from(document.querySelectorAll("[data-page]"));
const pageTitles = Object.fromEntries(tabs.map(tab => [tab.dataset.page, tab.textContent]));
const dateFormat = new Intl.DateTimeFormat("zh-CN", {dateStyle: "medium"});
const timeFormat = new Intl.DateTimeFormat("zh-CN", {hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false});
const labels = {tokyo: "东京", singapore: "新加坡", "los-angeles": "洛杉矶", frankfurt: "法兰克福",
  ai: "AI", streaming: "流媒体", "cn-direct": "CN直连", direct: "直连", proxy: "代理", block: "阻断"};
const showLabel = value => labels[value] || value || "—";
const displayDate = value => value ? dateFormat.format(new Date(value)) : "—";
const speeds = new Map();
let page = "overview";
let session;
let generation = 0;
let working = false;
let dnsFilter = "";
let dnsBody = null;

function dom(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.filter(child => child !== null && child !== undefined));
  return node;
}

async function api(path, method = "GET", data) {
  const headers = {"Accept": "application/json"};
  if (method !== "GET") headers["X-Requested-With"] = "den-ui";
  if (data !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch("/api/" + path, {
    method, headers, credentials: "same-origin", cache: "no-store",
    body: data === undefined ? undefined : JSON.stringify(data)
  });
  const message = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && path !== "login") showLogin();
    throw new Error(message.error || "请求失败，请重试");
  }
  return message;
}

function notify(message, kind = "") {
  const notice = byId("notice");
  notice.className = kind;
  notice.textContent = message;
}

function button(text, type, act) {
  const control = dom("button", type, text);
  control.type = "button";
  if (act) control.addEventListener("click", act);
  return control;
}

function badge(text, kind) {
  return dom("span", "badge" + (kind ? " " + kind : ""), text);
}

function statusBadge(mark) {
  const state = {"[ ✓ ]": ["运行中", "good"], "[ ✕ ]": ["未运行", "bad"], "[ - ]": ["未启用", ""], "[ ! ]": ["告警", "warn"]}[mark];
  return badge(...(state || ["未知", "warn"]));
}

function enabledBadge(enabled) {
  return enabled ? badge("已启用", "good") : badge("未启用", "");
}

function heading(title, accessory) {
  return dom("h2", "panel-head", dom("span", "", title), accessory);
}

function panel(title, content, accessory = null, wide = false) {
  return dom("section", "panel" + (wide ? " full" : ""), heading(title, accessory), content);
}

function kv(rows) {
  const body = dom("tbody");
  for (const [key, value] of rows) {
    const label = dom("th", "", key);
    label.scope = "row";
    body.append(dom("tr", "", label, dom("td", "", value ?? "—")));
  }
  return dom("div", "table-wrap", dom("table", "kv", body));
}

function table(columns, rows, empty = "暂无记录") {
  if (!rows || !rows.length) return dom("p", "empty", empty);
  const header = dom("tr");
  for (const name of columns) {
    const th = dom("th", "", name);
    th.scope = "col";
    header.append(th);
  }
  const body = dom("tbody");
  for (const row of rows) {
    body.append(dom("tr", "", ...row.map(value => dom("td", value?.tagName === "BUTTON" ? "actions-cell" : "", value ?? "—"))));
  }
  return dom("div", "table-wrap", dom("table", "", dom("thead", "", header), body));
}

function textField(title, name, opts = {}) {
  const input = dom("input");
  input.name = name;
  input.type = opts.type || "text";
  input.placeholder = opts.placeholder || "";
  input.required = opts.required || false;
  if (opts.value !== undefined) input.value = opts.value;
  if (input.type === "number") {
    input.min = "1";
    input.max = "65535";
  }
  return dom("label", "", dom("span", "", title), input);
}

function selectField(title, name, choices) {
  const input = dom("select");
  input.name = name;
  for (const [value, text] of choices) {
    const entry = dom("option", "", text);
    entry.value = value;
    input.append(entry);
  }
  return dom("label", "", dom("span", "", title), input);
}

function form(fields, submit, act, className = "form-grid") {
  const send = button(submit, "primary");
  send.type = "submit";
  const formNode = dom("form", className, ...fields, send);
  formNode.addEventListener("submit", event => {
    event.preventDefault();
    const data = new FormData(formNode);
    act(data, send);
  });
  return formNode;
}

function toggle(title, current, path, key = "enabled") {
  const input = dom("input");
  input.type = "checkbox";
  input.checked = !!current;
  input.addEventListener("change", async () => {
    const next = input.checked;
    if (!await act(input, path, "POST", {[key]: next})) input.checked = !next;
  });
  return dom("label", "toggle-row", dom("span", "", title), input);
}

async function act(trigger, endpoint, method = "POST", data, message = "更改已应用") {
  if (working) return false;
  working = true;
  trigger.disabled = true;
  byId("apply").disabled = true;
  notify("正在处理…");
  try {
    await api(endpoint, method, data);
    notify(message, "ok");
    await refreshPage();
    return true;
  } catch (error) {
    notify(error.message, "error");
    return false;
  } finally {
    working = false;
    trigger.disabled = false;
    byId("apply").disabled = false;
  }
}

function overview(status) {
  const platform = kv([
    ["主机名", status.hostname || "—"], ["软件版本", status.version], ["操作系统", status.os],
    ["内核版本", status.kernel], ["处理器架构", status.arch],
    ["SSL 到期", displayDate(status.sslExpiry)]
  ]);
  const services = dom("ul", "service-list", ...status.services.map(service =>
    dom("li", "", dom("span", "", service.name), statusBadge(service.badge))));
  const quick = [toggle("IPv6 双栈", status.ipv6, "ipv6"),
    toggle("动态 DNS", status.ddns, "ddns"), toggle("自动更新", status.autoUpdate, "autoupdate")];
  if (status.client) quick.push(toggle("去广告", status.client.adblock, "adblock"));
  if (status.server) quick.push(toggle("WARP", status.server.warp, "warp"));
  const detail = status.client ? panel("规则文件", fileStatus(status.client.rules)) :
    panel("服务端配置", kv([["服务域名", status.server?.domain], ["监听端口", String(status.server?.port || "—")],
      ["用户数", String(status.server?.users ?? 0)], ["L4 转发", String(status.server?.forwards ?? 0)],
      ["DNS 模式", status.server?.dohMode === "upstream" ? "指定上游" : "Unbound 递归"]]));
  return dom("div", "grid", panel("系统信息", platform), panel("服务状态", services),
    detail, panel("快捷开关", dom("div", "toggle-list", ...quick)));
}

function fileStatus(files) {
  return table(["文件", "状态"], Object.entries(files || {}).sort(([a], [b]) => a.localeCompare(b)).map(([name, exists]) => [
    dom("span", "mono", name), exists ? badge("就绪", "good") : badge("缺失", "warn")
  ]));
}

const csv = input => String(input || "").split(",").map(item => item.trim()).filter(Boolean);

async function routing(status) {
  if (!status.client) return panel("节点与分流", dom("p", "empty", "此页用于客户端节点和策略。"));
  const [nodes, policy] = await Promise.all([api("nodes"), api("routing")]);
  if (session.demo && speeds.size === 0) {
    for (const result of await api("nodes/speedtest", "POST", {})) speeds.set(result.tag, result);
  }
  const probe = button("并发测速", "primary small", async () => {
    if (working) return;
    working = true;
    probe.disabled = true;
    notify("正在并发测速…");
    try {
      for (const result of await api("nodes/speedtest", "POST", {})) speeds.set(result.tag, result);
      notify("测速完成", "ok");
      await refreshPage();
    } catch (error) {
      notify(error.message, "error");
    } finally {
      probe.disabled = false;
      working = false;
    }
  });
  const nodeRows = nodes.map(node => {
    const speed = speeds.get(node.tag);
    const host = node.host.includes(":") ? "[" + node.host + "]" : node.host;
    return [showLabel(node.tag), node.protocol.toUpperCase(), dom("span", "mono", host + ":" + node.port), node.transport,
      speed?.ok ? speed.totalMs.toFixed(1) + " ms" : "—",
      speed && !speed.ok ? badge("探测失败", "bad") : node.primary ? badge("主节点", "good") :
        speed ? badge("可用", "good") : badge("待测速", ""),
      node.primary ? "—" : button("设为主节点", "secondary small", event => act(event.currentTarget, "nodes/use", "POST", {tag: node.tag}))];
  });
  const groups = policy.groups || [];
  const groupRows = groups.map(group => [showLabel(group.tag), group.strategy || "leastPing",
    (group.nodes || []).map(showLabel).join("、") || "—"]);
  const ruleRows = (policy.rules || []).map((rule, index) => [
    String(index + 1), [...(rule.domain || []), ...(rule.ip || [])].join(" · ") || "全部流量",
    showLabel(rule.group || rule.outbound), button("删除", "danger small", event =>
      act(event.currentTarget, "routing/rules", "DELETE", {index: index + 1}))
  ]);
  const choices = [["outbound:direct", "直连"], ["outbound:proxy", "代理"], ["outbound:block", "阻断"],
    ...groups.map(group => ["group:" + group.tag, showLabel(group.tag)]),
    ...nodes.map(node => ["outbound:" + node.tag, showLabel(node.tag)])];
  const add = form([
    textField("域名匹配", "domain", {placeholder: "例如 geosite:openai"}),
    textField("IP 匹配", "ip", {placeholder: "例如 geoip:cn"}),
    selectField("出站或策略组", "target", choices)
  ], "新增规则", (values, send) => {
    const target = String(values.get("target"));
    const cut = target.indexOf(":");
    act(send, "routing/rules", "POST", {domain: csv(values.get("domain")), ip: csv(values.get("ip")),
      [target.slice(0, cut)]: target.slice(cut + 1)});
  });
  const rules = panel("分流规则", table(["序号", "匹配条件", "出站", "操作"], ruleRows), null, true);
  rules.append(dom("div", "panel-body", add));
  return dom("div", "grid", panel("节点列表", table(["节点", "协议", "地址", "传输", "延迟", "状态", "操作"], nodeRows), probe, true),
    panel("策略分流组", table(["策略组", "策略", "节点"], groupRows), null, true), rules);
}

function fillDNS(logs, target) {
  if (!target || !target.isConnected) return;
  const filter = dnsFilter.toLowerCase();
  const names = {ok: "已解析", blocked: "已拦截", nxdomain: "域名不存在", servfail: "上游失败", refused: "已拒绝", format: "格式错误", unknown: "未知"};
  const rows = logs.slice().reverse().map(entry => {
    const when = entry.time && !entry.time.startsWith("0001-") ? timeFormat.format(new Date(entry.time)) : "—";
    return {entry, when, result: names[entry.result] || "未知"};
  }).filter(row => [row.entry.domain, row.entry.type, row.result, row.when].join(" ").toLowerCase().includes(filter))
    .map(row => [row.when, dom("span", "mono", row.entry.domain), row.entry.type || "—",
      badge(row.result, row.entry.blocked ? "bad" : row.entry.result === "ok" ? "good" : "warn")]);
  target.replaceChildren(table(["时间", "查询域名", "类型", "结果"], rows, "暂无匹配的查询日志"));
}

async function refreshDNS() {
  if (!dnsBody || page !== "dns" || working || document.hidden) return;
  const target = dnsBody;
  try {
    const logs = await api("dns/logs");
    if (target === dnsBody && page === "dns") {
      target.logs = logs;
      fillDNS(logs, target);
    }
  } catch (error) {
    notify(error.message, "error");
  }
}

function domainList(title, list, entries) {
  const rows = (entries || []).map(domain => [dom("span", "mono", domain),
    button("删除", "danger small", event => act(event.currentTarget, "adblock", "POST", {list, domain, add: false}))]);
  const add = form([textField("域名", "domain", {placeholder: "example.com", required: true})],
    "添加", (data, send) => act(send, "adblock", "POST", {list, domain: data.get("domain").trim(), add: true}));
  const card = panel(title, table(["域名", "操作"], rows, "暂未添加域名"));
  card.append(dom("div", "panel-body", add));
  return card;
}

async function dns(status) {
  const cfg = await api("dns");
  const modes = {node: "节点自建 DoH", fallback: "经代理访问备用 DoH", unbound: "Unbound 递归", upstream: "指定上游"};
  const resolver = panel("DNS 上游", kv([["解析模式", modes[cfg.mode] || "—"],
    ["上游数量", String(cfg.upstreams || 0)], ["DNS 服务", statusBadge(status.services.find(service =>
      service.name === (status.client ? "mosdns" : "DoH 桥"))?.badge)]]));
  if (!status.client) return dom("div", "grid", resolver);
  const logs = await api("dns/logs");
  const control = dom("input");
  control.type = "search";
  control.value = dnsFilter;
  control.placeholder = "筛选域名、类型或结果";
  control.setAttribute("aria-label", "筛选 DNS 日志");
  const output = dom("div");
  output.logs = logs;
  control.addEventListener("input", () => {
    dnsFilter = control.value;
    fillDNS(output.logs, output);
  });
  const logPanel = panel("DNS 查询与拦截", dom("div", "panel-body", dom("div", "inline-form", control,
    button("刷新日志", "secondary", refreshDNS))), null, true);
  logPanel.append(output);
  const view = dom("div", "grid", resolver, panel("去广告", toggle("拦截跟踪与广告域名", cfg.adblock, "adblock")),
    domainList("白名单", "allow", cfg.allow), domainList("黑名单", "block", cfg.block), logPanel);
  return {view, after: () => {
    dnsBody = output;
    fillDNS(logs, output);
  }};
}

async function access(status) {
  if (status.client) {
    const c = status.client;
    return dom("div", "grid", panel("回家与穿透", kv([
      ["FWD0 · 回家分流", enabledBadge(c.fwd0)], ["FWD1 · 全局代理", enabledBadge(c.fwd1)],
      ["RproxyC · 反向穿透", enabledBadge(c.rproxyC)]])),
    panel("WireGuard", kv([["隧道配置", enabledBadge(c.wireguard)], ["服务状态",
      statusBadge(status.services.find(s => s.name === "WireGuard")?.badge)]])));
  }
  const forwards = await api("forwards");
  const rows = (forwards || []).map(rule => [rule.name, String(rule.listenPort), rule.targetHost + ":" + rule.targetPort,
    rule.proto || "tcp", button("删除", "danger small",
      event => act(event.currentTarget, "forwards", "DELETE", {name: rule.name}))]);
  const create = form([
    textField("规则名称", "name", {required: true}), textField("监听端口", "listenPort", {required: true, type: "number"}),
    textField("目标主机", "targetHost", {required: true}), textField("目标端口", "targetPort", {required: true, type: "number"}),
    selectField("协议", "proto", [["tcp", "TCP"], ["udp", "UDP"], ["tcp,udp", "TCP + UDP"]])
  ], "新增转发", (data, send) => act(send, "forwards", "POST", {
    name: data.get("name").trim(), listenPort: Number(data.get("listenPort")), targetHost: data.get("targetHost").trim(),
    targetPort: Number(data.get("targetPort")), proto: data.get("proto")
  }));
  const card = panel("L4 转发", table(["名称", "监听端口", "目标", "协议", "操作"], rows), null, true);
  card.append(dom("div", "panel-body", create));
  return dom("div", "grid", panel("反向穿透", kv([["RproxyS", status.server?.rproxyS === undefined ? badge("当前角色未提供", "") : enabledBadge(status.server.rproxyS)]])), card);
}

function network(status) {
  const general = [toggle("IPv6 双栈", status.ipv6, "ipv6")];
  if (status.server) general.push(toggle("WARP 出站", status.server.warp, "warp"));
  const cards = [panel("网络设置", dom("div", "toggle-list", ...general))];
  if (status.client) {
    const perf = status.client.perf;
    const performance = panel("转发与队列", dom("div", "toggle-list",
      toggle("CN 内核直连", perf.cnDirect, "perf", "cnDirect"),
      toggle("flowtable 转发加速", perf.flowtable, "perf", "flowtable"),
      toggle("CAKE 队列管理", perf.cake, "perf", "cake")));
    performance.append(dom("div", "panel-body", form([
      textField("CAKE 带宽", "bandwidth", {value: perf.cakeBandwidth || "", placeholder: "例如 500mbit"})
    ], "设置带宽", (data, send) => act(send, "perf", "POST", {cakeBandwidth: data.get("bandwidth").trim()}))));
    cards.push(performance);
  }
  return dom("div", "grid", ...cards);
}

async function system(status) {
  const certificate = await api("cert");
  const ssl = [
    ["主题", certificate?.subject], ["域名", certificate?.dnsNames?.join("、")],
    ["生效日期", displayDate(certificate?.notBefore)], ["到期日期", displayDate(certificate?.notAfter || status.sslExpiry)]
  ];
  const actions = dom("div", "toggle-list", toggle("动态 DNS", status.ddns, "ddns"), toggle("自动更新", status.autoUpdate, "autoupdate"));
  const services = panel("系统任务", actions);
  services.append(dom("div", "panel-body muted", "证书导入、同步与 DDNS 凭证请在终端中管理。"));
  return dom("div", "grid", panel("SSL 证书", kv(ssl), statusBadge(status.sslStatus)), services);
}

const layouts = {overview, routing, dns, access, network, system};

async function refreshPage() {
  const id = ++generation;
  const selected = page;
  try {
    const status = await api("status");
    const rendered = await layouts[selected](status);
    if (id !== generation) return;
    byId("role").textContent = status.role.toUpperCase();
    byId("role").hidden = false;
    byId("page-title").textContent = pageTitles[selected];
    byId("content").replaceChildren(rendered.view || rendered);
    dnsBody = null;
    if (rendered.after) rendered.after();
  } catch (error) {
    if (id === generation) notify(error.message, "error");
  }
}

function showLogin() {
  generation++;
  byId("startup").hidden = true;
  byId("dashboard").hidden = true;
  byId("navigation").hidden = true;
  byId("actions").hidden = true;
  byId("logout").hidden = true;
  byId("role").hidden = true;
  byId("login").hidden = false;
  byId("password").value = "";
  byId("username").focus();
}

async function start() {
  session = await api("session");
  byId("startup").hidden = true;
  byId("demo").hidden = !session.demo;
  if (!session.authenticated) {
    showLogin();
    return;
  }
  byId("login").hidden = true;
  byId("dashboard").hidden = false;
  byId("navigation").hidden = false;
  byId("actions").hidden = false;
  byId("logout").hidden = !session.required;
  await refreshPage();
}

for (const tab of tabs) {
  tab.addEventListener("click", () => {
    page = tab.dataset.page;
    for (const item of tabs) {
      if (item === tab) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    }
    byId("page-title").textContent = pageTitles[page];
    byId("content").replaceChildren(dom("p", "empty", "正在读取…"));
    refreshPage();
  });
}
byId("refresh").addEventListener("click", refreshPage);
byId("apply").addEventListener("click", event => act(event.currentTarget, "apply", "POST", undefined, "配置已应用"));
byId("logout").addEventListener("click", async () => {
  try {
    await api("logout", "POST");
    speeds.clear();
    showLogin();
  } catch (error) {
    notify(error.message, "error");
  }
});
byId("login-form").addEventListener("submit", async event => {
  event.preventDefault();
  const formNode = event.currentTarget;
  const values = new FormData(formNode);
  const send = formNode.querySelector("button");
  const feedback = byId("login-error");
  send.disabled = true;
  feedback.hidden = true;
  try {
    await api("login", "POST", {username: values.get("username"), password: values.get("password")});
    byId("password").value = "";
    await start();
  } catch (error) {
    feedback.textContent = error.message;
    feedback.hidden = false;
  } finally {
    send.disabled = false;
  }
});
setInterval(refreshDNS, 5000);
start().catch(error => { byId("startup").textContent = error.message; });

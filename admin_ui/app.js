const main = document.querySelector("#main");
const nav = document.querySelector("#nav");
const dialog = document.querySelector("#dialog");
const notice = document.querySelector("#notice");
const badge = document.querySelector("#pending");
const labels = {allow: "允许", ask: "每次确认", deny: "拒绝", inherit: "继承"};
const permissions = {read: "读取", write: "写入", shell: "Shell"};
let macOS = false;
const networkLabels = {offline: "离线", host: "使用本机网络"};
const toolLabels = {list_files: "列出目录", read_file: "读取文件", write_file: "写入文件", run_shell: "运行 Shell"};
const outcomeLabels = {owner: "由本机用户处理", timeout: "超时", cancelled: "请求已取消", policy_changed: "审批期间策略已变更"};
const decisionLabels = {deny: "拒绝", allow: "允许一次", remember: "允许并记住"};
const pages = {overview: "概览", approvals: "审批", locations: "访问位置", sandbox: "沙盒", oauth: "OAuth 客户端", settings: "设置"};
const pathURL = (path) => path.split("/").map(encodeURIComponent).join("/");
let page = "overview";
let sandboxScope = "";
let refreshID = 0;
let refreshTimer;
let noticeTimer;
let stream;
let authenticated = false;
let formDirty = false;

function el(tag, classes = "", content = "") {
  const node = document.createElement(tag);
  if (classes) node.className = classes;
  if (content !== "") node.textContent = String(content);
  return node;
}
function add(parent, ...children) {
  parent.append(...children.filter((child) => child != null));
  return parent;
}
function button(label, action, classes = "") {
  const node = el("button", classes, label);
  node.type = "button";
  node.addEventListener("click", async () => {
    node.disabled = true;
    try { await action(); }
    catch (error) { showNotice(error.message, true); }
    finally { node.disabled = false; }
  });
  return node;
}
function showNotice(message, isError = false) {
  notice.textContent = message;
  notice.classList.toggle("error", isError);
  notice.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { notice.hidden = true; }, isError ? 8500 : 3500);
}
function field(label, input, help = "") {
  return add(el("label", "field"), el("span", "", label), input, help && el("small", "", help));
}
function input(value = "", type = "text") {
  const node = el("input");
  node.type = type;
  node.value = value ?? "";
  return node;
}
function textArea(value) {
  const node = el("textarea", "path");
  node.value = value;
  node.spellcheck = false;
  return node;
}
function select(entries, value) {
  const node = el("select");
  for (const [key, name] of Object.entries(entries)) {
    const option = el("option", "", name);
    option.value = key;
    node.append(option);
  }
  node.value = value;
  return node;
}
function section(title, ...children) {
  return add(el("section", "section"), el("h2", "", title), ...children);
}
function heading(name, ...actions) {
  return add(el("header", "row between"), el("h1", "", name), ...actions);
}
function definition(entries) {
  const list = el("dl");
  for (const [key, value] of entries) add(list, el("dt", "muted", key), el("dd", "", value));
  return list;
}
function copyAction(value) {
  return button("复制", async () => {
    await navigator.clipboard.writeText(value);
    showNotice("已复制。");
  });
}
function copyField(label, value, privateValue = false) {
  const box = input(value, privateValue ? "password" : "text");
  box.className = "secret";
  box.readOnly = true;
  const labelNode = field(label, box);
  if (privateValue) add(labelNode, button("显示或隐藏", () => { box.type = box.type === "password" ? "text" : "password"; }));
  return add(el("div", "copy-row"), labelNode, copyAction(value));
}
function date(value) {
  return new Date(typeof value === "number" ? value * 1000 : value).toLocaleString();
}
function signInRequired(message = "请从系统应用菜单重新打开「Arch MCP 管理」。") {
  authenticated = false;
  stream?.close();
  if (dialog.open) dialog.close();
  nav.hidden = true;
  main.replaceChildren(heading("Arch MCP 管理"), section("需要本机登录", el("p", "", message)));
}
async function api(path, {method = "GET", body, background = false} = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (background) headers["X-Admin-Background"] = "1";
  const response = await fetch(path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin", cache: "no-store",
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && path !== "/api/login") signInRequired();
    throw new Error(data.error || `操作失败（${response.status}）。`);
  }
  return data;
}
async function mutate(path, method, body, close = false) {
  const result = await api(path, {method, body});
  if (close) dialog.close();
  formDirty = false;
  showNotice("已保存。");
  await refresh();
  return result;
}
function modal(title, ...content) {
  const titleNode = el("h2", "", title);
  titleNode.id = "dialog-title";
  dialog.replaceChildren(add(el("div", "row between"), titleNode, button("关闭", () => dialog.close())), ...content);
  if (!dialog.open) dialog.showModal();
}
function guardDelete(title, message, action) {
  modal(title, el("p", "", message),
    add(el("div", "actions"), button("确认移除", action, "danger"), button("取消", () => dialog.close())));
}
function count(pending, callbacks) {
  badge.textContent = pending + callbacks;
  badge.hidden = !Number(badge.textContent);
}
function historyList(history, limit) {
  const result = el("div");
  for (const record of history.audit.slice(0, limit)) {
    const action = {started: "开始", finished: "完成", denied: "拒绝", error: "失败", cancelled: "取消",
      approved: "已批准", approval_requested: "待审批"}[record.status] ?? record.status;
    add(result, el("p", "", `${date(record.ts)} · ${toolLabels[record.tool] ?? record.tool} · ${action} · ${record.path ?? record.subdir ?? ""}`));
  }
  if (!result.childElementCount) add(result, el("p", "muted", "暂无活动。"));
  return result;
}
const pendingCallbacks = (background) => api("/api/oauth/callbacks", {background});

async function overview(background) {
  const [state, activity, callbacks] = await Promise.all([
    api("/api/state", {background}), api("/api/history", {background}), pendingCallbacks(background),
  ]);
  count(state.pending, callbacks.length);
  const sandbox = {checking: "正在检查", ok: "可用", error: "检查失败"}[state.sandbox.status];
  const cards = add(el("div", "cards"),
    add(el("div", "card"), el("h2", "", "MCP 服务"), el("p", "metric", "运行中")),
    add(el("div", "card"), el("h2", "", macOS ? "命令沙盒 · Seatbelt" : "命令沙盒 · Bubblewrap"), el("p", "metric", sandbox),
      state.sandbox.detail && el("small", "error", state.sandbox.detail)),
    add(el("div", "card"), el("h2", "", "待审批"), el("p", "metric", state.pending + callbacks.length),
      button("打开审批", () => navigate("approvals"))));
  return [heading("概览"), cards,
    section("远程接入", copyField("MCP URL", state.mcp_url),
      state.notification_error && el("p", "error", state.notification_error)),
    section("最近活动", historyList(activity, 8)),
    state.migration.length ? section("配置迁移", ...state.migration.map((line) => el("p", "muted", line))) : null];
}
function approvalCard(item, readOnly = false) {
  const card = el("article", "card");
  const title = el("h3", "", item.summary);
  add(card, title, definition(item.fields),
    item.body && el("strong", "", item.tool === "run_shell" ? "完整命令" : "写入预览"),
    item.body && el("pre", "", item.body));
  if (readOnly) {
    const decision = [date(item.decided_at ?? item.created), decisionLabels[item.outcome], outcomeLabels[item.decided_by]];
    add(card, el("small", "", decision.filter(Boolean).join(" · ")));
    return card;
  }
  const clock = el("p", "muted");
  clock.dataset.deadline = item.deadline;
  const path = `/api/approvals/${encodeURIComponent(item.id)}`;
  return add(card, clock, item.remember && el("small", "", item.remember),
    add(el("div", "actions"),
      button("允许一次", () => mutate(path, "POST", {action: "allow_once"}), "primary"),
      item.remember && button("允许并记住", () => mutate(path, "POST", {action: "allow_and_remember"})),
      button("拒绝", () => mutate(path, "POST", {action: "deny"}), "danger")));
}
function callbackCard(entry) {
  const values = {client_id: entry.client_id, uri: entry.uri, previous: entry.previous};
  return add(el("article", "card"), el("h3", "", entry.name), el("code", "", entry.uri),
    add(el("div", "actions"), copyAction(entry.uri),
      button("批准此回调", () => mutate("/api/oauth/callbacks", "PUT", values), "primary"),
      button("拒绝", () => mutate("/api/oauth/callbacks", "DELETE", {...values, pending: true}), "danger")));
}
async function approvals(background) {
  const [items, callbacks, history, state] = await Promise.all([
    api("/api/approvals", {background}), pendingCallbacks(background),
    api("/api/history", {background}), api("/api/state", {background}),
  ]);
  count(items.length, callbacks.length);
  const recent = history.approvals.map((item) => {
    const details = el("details");
    const label = [date(item.created), toolLabels[item.tool] ?? item.tool, decisionLabels[item.outcome]];
    return add(details, el("summary", "", label.filter(Boolean).join(" · ")),
      approvalCard(item, true));
  });
  return [heading("审批"), state.notification_error ? el("p", "error", state.notification_error) : null,
    section("待审批的工具调用", ...(items.length ? items.map((item) => approvalCard(item)) : [el("p", "muted", "没有待审批的工具调用。")])),
    section("OAuth 新回调", ...(callbacks.length ? [
      el("p", "muted", "确认是自己发起的连接后再批准。批准后回到原授权页面提交授权口令。"),
      ...callbacks.map(callbackCard),
    ] : [el("p", "muted", "没有待批准的回调。")])),
    section("审批历史", ...(recent.length ? recent : [el("p", "muted", "暂无审批记录。")])),
    section("服务活动", historyList(history, 15))];
}

function permissionForm(values) {
  const grid = el("div", "grid");
  const fields = {};
  for (const [key, name] of Object.entries(permissions)) {
    fields[key] = select({inherit: labels.inherit, allow: labels.allow, ask: labels.ask, deny: labels.deny},
      values[key] ?? "inherit");
    add(grid, field(name, fields[key]));
  }
  return {grid, values: () => Object.fromEntries(Object.entries(fields).filter(([, control]) => control.value !== "inherit")
    .map(([key, control]) => [key, control.value]))};
}
function permissionName(action) {
  return labels[action] ?? labels.inherit;
}
function locationEditor(location, parent = null) {
  const isNew = !location;
  const path = input(location?.scope ?? (parent ? `${parent.scope}/` : ""));
  const controls = permissionForm(location?.rule ?? {});
  function chosenScope() {
    const scope = path.value.trim();
    if (parent && (!scope.startsWith(`${parent.scope}/`) || scope.endsWith("/"))) throw new Error("请输入该位置下的子目录。");
    return scope;
  }
  const save = button("保存权限", async () => {
    const scope = chosenScope();
    await mutate(`/api/locations/${pathURL(scope)}`, "PUT",
      {previous: location?.rule ?? {}, permissions: controls.values()}, true);
  }, "primary");
  path.readOnly = !isNew;
  const sandboxButton = parent && button("配置子目录沙盒", async () => {
    sandboxScope = chosenScope();
    dialog.close();
    await navigate("sandbox");
  });
  modal(parent ? "添加子目录权限" : "编辑权限", field("访问位置", path), controls.grid,
    add(el("div", "actions"), save, sandboxButton));
}
function suggestedAlias(path, rows) {
  const used = new Set(rows.map((row) => row.scope));
  const basename = path.split("/").at(-1);
  if (/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(basename) && !used.has(basename)) return basename;
  let number = 1;
  while (used.has(`folder-${number}`)) number += 1;
  return `folder-${number}`;
}
function locationPathEditor(rows, location = null) {
  const path = input(location?.path ?? "");
  const alias = input(location?.scope ?? "");
  alias.readOnly = Boolean(location);
  const controls = permissionForm({read: "allow", write: "ask", shell: "ask"});
  const browsePath = input(path.value);
  browsePath.placeholder = "主目录";
  const picker = el("div", "picker-list");
  const reason = el("small", "muted");
  let browseID = 0;
  let aliasEdited = false;
  alias.addEventListener("input", () => { aliasEdited = Boolean(alias.value); });
  function choose(value) {
    path.value = value;
    if (!location && !aliasEdited) alias.value = suggestedAlias(value, rows);
  }
  path.addEventListener("change", () => choose(path.value.trim()));
  async function browse(value) {
    const current = ++browseID;
    const data = await api(value ? `/api/fs/browse?path=${encodeURIComponent(value)}` : "/api/fs/browse");
    if (current !== browseID || !picker.isConnected) return;
    browsePath.value = data.path;
    reason.textContent = data.problem ?? (data.truncated ? "当前显示前 200 个目录。" : "");
    const currentButton = button("选择当前目录", () => choose(data.path), "primary");
    currentButton.disabled = Boolean(data.problem);
    picker.replaceChildren(add(el("div", "row"),
      data.parent && button("上一级", () => browse(data.parent)), currentButton),
      ...data.children.map((entry) => add(el("div"), button(entry.name, () => browse(entry.path)),
        entry.problem && el("small", "", entry.problem))));
  }
  const browseArea = add(el("details"), el("summary", "", "浏览本机目录"),
    field("浏览路径", browsePath), button("打开路径", () => browse(browsePath.value.trim())), reason, picker);
  browseArea.addEventListener("toggle", () => {
    if (browseArea.open && !picker.childElementCount) browse(browsePath.value).catch((error) => showNotice(error.message, true));
  });
  modal(location ? "更换宿主目录" : "添加共享文件夹", field("宿主机绝对路径", path), browseArea,
    field("MCP 别名", alias, "远程路径以此名称开头。"),
    location ? null : controls.grid,
    add(el("div", "actions"), button("保存位置", async () => {
      if (!alias.value.trim() || !path.value.trim()) throw new Error("请填写宿主路径与别名。");
      await mutate(`/api/locations/${encodeURIComponent(alias.value.trim())}`, "PUT",
        {previous: location?.path ?? null, path: path.value.trim(), permissions: controls.values()}, true);
    }, "primary")));
}
async function locations(background) {
  const rows = await api("/api/locations", {background});
  const table = el("table");
  const headers = ["位置", "读取", "写入", "Shell", "操作"];
  add(table, add(el("thead"), add(el("tr"), ...headers.map((title) => el("th", "", title)))));
  const body = el("tbody");
  for (const row of rows) {
    const first = add(el("td", row.root ? "" : "child"), el("strong", "", row.scope),
      el("small", "path", row.path),
      row.problem && el("small", "error", row.problem));
    const effective = Object.keys(permissions).map((key) => {
      const info = row.effective[key];
      const source = {tools: "全局默认", denied_file_globs: "禁止路径"}[info.source] ?? info.source;
      const additional = key === "shell" && info.action !== "deny" ?
        ` · ${info.readonly ? "只读 · " : ""}${networkLabels[info.network]}` :
        key === "read" && info.listing !== info.action ? ` · 列出目录 ${permissionName(info.listing)}` : "";
      return add(el("td"), el("span", "", `${permissionName(info.configured)} → ${permissionName(info.action)}${additional}`),
        source && el("small", "", source));
    });
    const option = add(el("div", "row"), button("编辑权限", () => locationEditor(row)),
      row.root && button("更换目录", () => locationPathEditor(rows, row)),
      row.root && button("添加子规则", () => locationEditor(null, row)),
      button("沙盒", () => { sandboxScope = row.scope; return navigate("sandbox"); }),
      (row.root || Object.keys(row.rule).length) ? button(row.root ? "移除位置" : "移除规则", () => {
        const message = row.root ? `移除「${row.scope}」会撤销该共享及其下的规则。` : `移除「${row.scope}」的目录规则。`;
        guardDelete("移除访问规则", message, () => mutate(`/api/locations/${pathURL(row.scope)}`, "DELETE",
          {previous: row.root ? row.path : row.rule}, true));
      }, "danger") : null);
    add(body, add(el("tr"), first, ...effective, add(el("td"), option)));
  }
  add(table, body);
  return [heading("访问位置", button("添加共享文件夹", () => locationPathEditor(rows), "primary")),
    rows.length ? add(el("section", "section table"), table) : el("p", "muted", "还没有共享目录。")];
}

function dirty(element) {
  element.addEventListener("input", () => { formDirty = true; });
  return element;
}
function mappingInput(values) {
  return textArea(values === undefined ? "" : JSON.stringify(values, null, 2));
}
function parsedMapping(control) {
  if (!control.value.trim()) return undefined;
  let value;
  try { value = JSON.parse(control.value); }
  catch { throw new Error("请使用 JSON 对象，例如 { \"别名\": \"路径\" }。"); }
  if (!value || Array.isArray(value) || typeof value !== "object") throw new Error("请输入 JSON 对象。");
  return value;
}
async function sandbox(background) {
  const rows = await api("/api/locations", {background});
  if (!rows.length) return [heading("沙盒"), el("p", "muted", "先在访问位置中添加一个共享目录。")];
  if (!rows.some((row) => row.scope === sandboxScope.split("/")[0])) sandboxScope = rows[0].scope;
  const scopes = Object.fromEntries(rows.map((row) => [row.scope, row.scope]));
  const selector = select({...scopes, [sandboxScope]: sandboxScope}, sandboxScope);
  selector.addEventListener("change", () => {
    if (formDirty && !window.confirm("放弃当前沙盒设置中的未保存修改？")) {
      selector.value = sandboxScope;
      return;
    }
    sandboxScope = selector.value;
    formDirty = false;
    refresh().catch((error) => showNotice(error.message, true));
  });
  const url = `/api/sandbox/${pathURL(sandboxScope)}`;
  const {rule, effective, ssh_targets: targets} = await api(url, {background});
  const mountModes = {inherit: "继承", policy: "按目录权限", readonly: "强制只读"};
  const deviceModes = {inherit: "继承", minimal: "基础设备", render: "基础设备和 DRM 渲染节点"};
  const procModes = {inherit: "继承", true: "显示", false: "隐藏"};
  const passwdModes = {inherit: "继承", true: "只读挂载", false: "关闭"};
  const mount = select(mountModes, rule.mount ?? "inherit");
  const passwd = select(passwdModes, rule.host_passwd === undefined ? "inherit" : String(rule.host_passwd));
  const network = select({inherit: "继承", ...networkLabels}, rule.network ?? "inherit");
  const sshModes = Object.fromEntries(targets.map((target) => [target, target]));
  if (rule.ssh_target) sshModes[rule.ssh_target] = rule.ssh_target;
  const ssh = select({...sshModes, "@inherit": "继承", "@off": "关闭"},
    Object.hasOwn(rule, "ssh_target") ? rule.ssh_target ?? "@off" : "@inherit");
  const activeSSH = effective.network === "host" && effective.host_passwd ? effective.ssh_target : null;
  const proc = select(procModes, rule.proc === undefined ? "inherit" : String(rule.proc));
  const tmp = input(rule.tmp_mib ?? "", "number");
  tmp.min = 8;
  tmp.max = 256;
  tmp.placeholder = "继承";
  const devices = select(deviceModes, rule.devices ?? "inherit");
  const env = mappingInput(rule.environment);
  const mappingValue = (value) => Object.keys(value).length ? JSON.stringify(value) : "无";
  const note = (value) => `仅 Shell 可见。当前生效 ${value}。`;
  const form = dirty(add(el("div"),
    add(el("div", "grid"),
      field("工作目录挂载", mount, note(mountModes[effective.mount])),
      macOS ? null : field("宿主 /etc/passwd", passwd, note(passwdModes[String(effective.host_passwd)])),
      field("Shell 网络", network, `当前生效 ${networkLabels[effective.network]}。启用后可连接互联网、局域网和本机端口。下级显式离线时，包含它的上级也离线。`),
      macOS ? null : field("SSH 目标", ssh, `当前生效 ${activeSSH ?? "无"}。需要使用本机网络及宿主 /etc/passwd。`),
      macOS ? null : field("/proc", proc, note(procModes[String(effective.proc)])),
      macOS ? null : field("/tmp 上限（MiB）", tmp, note(effective.tmp_mib)),
      macOS ? null : field("设备", devices, note(deviceModes[effective.devices]))),
    macOS ? el("small", "muted", "使用 macOS Seatbelt。命令在所选目录的原路径执行，临时目录由系统分配。") : null,
    field("额外环境变量（JSON）", env, note(mappingValue(effective.environment))),
    el("small", "muted", "环境变量留空时继承。填写 {} 会清除继承的变量。")));
  const save = button("保存沙盒设置", async () => {
    if (!tmp.checkValidity()) { tmp.reportValidity(); return; }
    const values = Object.fromEntries(Object.entries({
      mount: mount.value === "inherit" ? undefined : mount.value,
      host_passwd: passwd.value === "inherit" ? undefined : passwd.value === "true",
      network: network.value === "inherit" ? undefined : network.value,
      ssh_target: ssh.value === "@inherit" ? undefined : ssh.value === "@off" ? null : ssh.value,
      proc: proc.value === "inherit" ? undefined : proc.value === "true",
      tmp_mib: tmp.value === "" ? undefined : Number(tmp.value),
      devices: devices.value === "inherit" ? undefined : devices.value,
      environment: parsedMapping(env),
    }).filter(([, value]) => value !== undefined));
    await mutate(url, "PUT", {previous: rule, rule: values});
  }, "primary");
  return [heading("沙盒"), section("按访问位置配置", field("访问位置", selector), form,
    add(el("div", "actions"), save))];
}
function oauthCallbackForm(client, existing = null) {
  const uri = input(existing?.uri ?? "");
  uri.readOnly = Boolean(existing);
  const port = input("", "checkbox");
  port.checked = existing?.any_port ?? false;
  const checkbox = add(el("label", "check"), port, el("span", "", "允许本机 HTTP 回调使用动态端口"));
  modal(existing ? "编辑回调" : "添加回调",
    field("客户端使用的完整回调 URI", uri, "通常可在审批页直接批准客户端发来的地址。"),
    checkbox, add(el("div", "actions"), button("保存回调", () => mutate("/api/oauth/callbacks", "PUT", {
      client_id: client.id, previous: client.previous, uri: uri.value.trim(), any_port: port.checked,
    }, true), "primary")));
}
function oauthClientForm() {
  const name = input();
  const type = select({confidential: "使用客户端密钥", public: "公开客户端（PKCE S256）"}, "confidential");
  modal("添加 OAuth 客户端", field("名称", name), field("验证方式", type),
    add(el("div", "actions"), button("添加客户端", () => mutate("/api/oauth/clients", "POST", {
      name: name.value.trim(), public: type.value === "public",
    }, true), "primary")));
}
async function oauth(background) {
  const data = await api("/api/oauth/clients", {background});
  const clients = data.clients.map((client) => {
    const clientActions = add(el("div", "actions"), button("添加回调", () => oauthCallbackForm(client)),
      !client.default && button("移除客户端", () => guardDelete("移除客户端", `移除「${client.name}」会撤销其远程访问。`,
        () => mutate(`/api/oauth/clients/${encodeURIComponent(client.id)}`, "DELETE", {previous: client.previous}, true)), "danger"));
    const redirects = client.redirects.map((entry) => add(el("div", "card"),
      el("code", "", entry.uri), entry.any_port && el("small", "", "允许本机动态端口"), add(el("div", "actions"),
        copyAction(entry.uri), button("编辑", () => oauthCallbackForm(client, entry)),
        button("移除", () => guardDelete("移除回调", entry.uri, () => mutate("/api/oauth/callbacks", "DELETE", {
          client_id: client.id, uri: entry.uri, previous: client.previous,
        }, true)), "danger"))));
    return section(client.name, copyField("客户端 ID", client.id),
      client.secret ? copyField("客户端密钥", client.secret, true) : el("p", "muted", "公开客户端 · PKCE S256"),
      clientActions, ...(redirects.length ? redirects : [el("p", "muted", "还没有已批准的回调。")]));
  });
  const connection = section("接入信息", ...Object.entries(data.server).map(([key, value]) => copyField(key, value)),
    copyField("授权口令", data.pin, true));
  return [heading("OAuth 客户端", button("添加客户端", oauthClientForm, "primary")), connection, ...clients];
}
function lines(area) {
  return area.value.split("\n").map((line) => line.trim()).filter(Boolean);
}
async function settings(background) {
  const [{previous, settings: values}, locations] = await Promise.all([
    api("/api/policy", {background}), api("/api/locations", {background}),
  ]);
  const timeout = input(values.confirm_timeout_seconds, "number");
  timeout.min = 5;
  timeout.max = 120;
  timeout.required = true;
  const defaults = Object.fromEntries(Object.keys(toolLabels).map((key) => [key, select({
    allow: labels.allow, ask: labels.ask, deny: labels.deny,
  }, values.tools[key])]));
  const globs = textArea(values.denied_file_globs.join("\n"));
  const deny = textArea(values.shell.deny_patterns.join("\n"));
  const allow = textArea(values.shell.allow_patterns.join("\n"));
  const form = dirty(add(el("div"), field("审批时限（秒）", timeout, "默认 45 秒，可设为 5–120 秒。适用于系统弹窗和管理页。"),
    add(el("div", "grid"), ...Object.entries(defaults).map(([key, control]) => field(toolLabels[key], control))),
    field("禁止访问的路径通配符", globs, "每行一个。"),
    field("Shell 拒绝规则（正则）", deny, "每行一个。命中后直接拒绝。"),
    field("Shell 只读白名单（正则）", allow, "每行一个。适用于内置的简单只读命令。")));
  const save = button("保存全局策略", async () => {
    if (!timeout.checkValidity()) { timeout.reportValidity(); return; }
    await mutate("/api/policy", "PUT", {previous, settings: {
      confirm_backend: "zenity", confirm_timeout_seconds: Number(timeout.value),
      tools: Object.fromEntries(Object.entries(defaults).map(([key, control]) => [key, control.value])),
      denied_file_globs: lines(globs), shell: {allow_patterns: lines(allow), deny_patterns: lines(deny)},
    }});
  }, "primary");
  const choices = Object.fromEntries(locations.map((entry) => [entry.scope, entry.scope]));
  const scope = select(choices, Object.keys(choices)[0]);
  const command = input();
  const result = el("p", "muted");
  const preview = section("预览命令权限",
    locations.length ? field("位置", scope) : el("p", "muted", "先添加访问位置。"),
    field("命令", command, "预览使用已保存的策略。"), result);
  const check = button("检查权限", async () => {
    const info = await api("/api/policy/preview", {method: "POST", body: {scope: scope.value, command: command.value}});
    result.textContent = info.action === "deny" ? `拒绝 · ${info.reason}` :
      [permissionName(info.action), info.readonly ? "只读" : "读写", networkLabels[info.network]].join(" · ");
  });
  check.disabled = !locations.length;
  add(preview, check);
  return [heading("设置"), section("全局权限策略", form, add(el("div", "actions"), save)), preview];
}

const renders = {overview, approvals, locations, sandbox, oauth, settings};
async function refresh(background = false) {
  if (!authenticated) return;
  const current = ++refreshID;
  if (background && (formDirty || dialog.open || !["overview", "approvals"].includes(page))) {
    const [items, callbacks] = await Promise.all([api("/api/approvals", {background}), pendingCallbacks(background)]);
    if (current === refreshID) count(items.length, callbacks.length);
    return;
  }
  const nodes = await renders[page](background);
  if (authenticated && current === refreshID) {
    main.replaceChildren(...nodes.filter(Boolean));
    updateClocks();
  }
}
async function navigate(next) {
  if (next !== page && formDirty && !window.confirm("放弃当前页面上的未保存修改？")) return;
  if (next !== page) formDirty = false;
  page = next;
  for (const item of nav.querySelectorAll("button[data-page]")) {
    if (item.dataset.page === next) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  }
  if (!dialog.open) main.focus({preventScroll: true});
  await refresh();
}
function updateClocks() {
  for (const clock of main.querySelectorAll("[data-deadline]")) {
    const seconds = Math.max(0, Math.ceil(Number(clock.dataset.deadline) - Date.now() / 1000));
    clock.textContent = seconds ? `剩余 ${seconds} 秒` : "审批已到期";
    if (!seconds) for (const control of clock.parentElement.querySelectorAll("button")) control.disabled = true;
  }
}
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => refresh(true).catch((error) => {
    if (authenticated) showNotice(error.message, true);
  }), 70);
}
nav.addEventListener("click", (event) => {
  const next = event.target.closest("button[data-page]")?.dataset.page;
  if (next) navigate(next).catch((error) => showNotice(error.message, true));
});
dialog.addEventListener("close", scheduleRefresh);
window.addEventListener("focus", scheduleRefresh);
setInterval(updateClocks, 1000);

async function start() {
  const ticket = location.pathname === "/login" ? location.hash.slice(1) : "";
  if (ticket) {
    history.replaceState(null, "", "/");
    try { await api("/api/login", {method: "POST", body: {ticket}}); }
    catch (error) { signInRequired(error.message); return; }
  }
  macOS = (await api("/api/state")).platform === "darwin";
  authenticated = true;
  nav.hidden = false;
  await navigate("overview");
  stream = new EventSource("/api/events");
  stream.onmessage = scheduleRefresh;
  stream.addEventListener("expired", () => signInRequired());
  stream.onerror = scheduleRefresh;
}
start().catch((error) => { if (authenticated) showNotice(error.message, true); });

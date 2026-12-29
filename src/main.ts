import { invoke } from '@tauri-apps/api/core';
import './styles.css';

interface Asn1Node {
  label: string;
  tag_hex: string;
  tag_name: string;
  offset: number;
  header_len: number;
  value_len: number;
  total_len: number;
  value_summary: string;
  value_hex: string;
  children: Asn1Node[];
}

interface GeneratedTestKeypair {
  private_key_hex: string;
  public_key_x_hex: string;
  public_key_y_hex: string;
  public_key_uncompressed_hex: string;
}

interface GenerateOptions {
  sym_alg_oid: 'sm4_ecb' | 'sm4';
  include_alg_null_param: boolean;
  padding: 'no_padding' | 'pkcs7';
}

interface EnvelopedKeyResult {
  der_bytes: number[];
  der_hex: string;
  der_base64: string;
  der_pem: string;
  der_size: number;
  external_public_key_x: string;
  external_public_key_y: string;
  generated_private_key_d: string;
  generated_public_key_x: string;
  generated_public_key_y: string;
  generated_public_key_uncompressed: string;
  symmetric_key_hex: string;
  sym_alg_oid: string;
  sym_alg_name: string;
  include_alg_null_param: boolean;
  padding_mode: string;
  encrypted_private_key_hex: string;
  sm2_cipher_c1_x: string;
  sm2_cipher_c1_y: string;
  sm2_cipher_c3_hash: string;
  sm2_cipher_c2_ciphertext: string;
  asn1_tree: Asn1Node;
}

interface ParsedEnvelopedKey {
  der_hex: string;
  der_base64: string;
  der_size: number;
  sym_alg_oid: string;
  sym_alg_name: string;
  has_null_param: boolean;
  sm2_cipher_c1_x: string;
  sm2_cipher_c1_y: string;
  sm2_cipher_c3_hash: string;
  sm2_cipher_c2_ciphertext: string;
  sm2_public_key_uncompressed: string;
  sm2_public_key_x: string;
  sm2_public_key_y: string;
  public_key_on_curve: boolean;
  encrypted_private_key_hex: string;
  encrypted_private_key_len: number;
  detected_padding_hint: string;
  asn1_tree: Asn1Node;
}

interface VerifyResult {
  matched: boolean;
  message: string;
  recovered_sym_key_hex: string;
  recovered_private_key_d: string;
  derived_public_key_x: string;
  derived_public_key_y: string;
  detected_padding: string;
  parsed: ParsedEnvelopedKey;
}

interface OpenedDerFile {
  path: string;
  filename: string;
  size: number;
  content_mode: string;
  text: string;
  der_hex: string;
}

const isTauri = '__TAURI_INTERNALS__' in window;

let lastGenerated: EnvelopedKeyResult | null = null;
let lastTestKeypair: GeneratedTestKeypair | null = null;
let toastTimer: number | undefined;
let announceTimer: number | undefined;
let announcedField: Element | null = null;

const announcer = document.getElementById('aria-announcer')!;
const toastEl = document.getElementById('toast')!;

function $<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

function showToast(message: string): void {
  toastEl.textContent = message;
  toastEl.hidden = false;
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toastEl.hidden = true;
  }, 2800);
}

function stripHex(value: string): string {
  const trimmed = value.trim().replace(/^0[xX]/, '');
  return trimmed.replace(/[\s:\-]/g, '');
}

function formatHexLines(hex: string, maxCharsPerLine = 64): string {
  const cleaned = stripHex(hex);
  if (!cleaned) return '';
  const lines: string[] = [];
  for (let i = 0; i < cleaned.length; i += maxCharsPerLine) {
    lines.push(cleaned.slice(i, i + maxCharsPerLine));
  }
  return lines.join('\n');
}

function updateHexCounter(input: HTMLInputElement, counterEl: HTMLElement): void {
  const len = stripHex(input.value).length;
  const isHex = /^[0-9a-fA-F]*$/.test(stripHex(input.value));
  counterEl.textContent = `${len} / 64 hex`;
  counterEl.classList.toggle('ok', len === 64 && isHex);
}

function spokenText(node: Node): string {
  const copy = node.cloneNode(true) as HTMLElement;
  copy.querySelectorAll?.('[aria-hidden="true"]').forEach((n) => n.remove());
  copy.querySelectorAll?.('[role="img"][aria-label]').forEach((n) => {
    n.replaceWith(`${n.getAttribute('aria-label')}: `);
  });
  return (copy.textContent || '').replace(/\s+/g, ' ').trim();
}

function linkError(el: HTMLElement, shown: boolean): void {
  const errorId = el.dataset.error;
  if (!errorId) return;
  const ids = (el.getAttribute('aria-describedby') || '')
    .split(/\s+/)
    .filter((id) => id && id !== errorId);
  if (shown) ids.push(errorId);
  if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
  else el.removeAttribute('aria-describedby');
}

function announceError(el: HTMLInputElement | HTMLTextAreaElement): void {
  const errorId = el.dataset.error;
  if (!errorId) return;
  const errorEl = document.getElementById(errorId);
  if (!errorEl) return;
  const label = el.labels?.[0] ? `${spokenText(el.labels[0])}: ` : '';
  window.clearTimeout(announceTimer);
  announcer.textContent = '';
  announcedField = el;
  announceTimer = window.setTimeout(() => {
    announcer.textContent = label + spokenText(errorEl);
  }, 500);
}

function setupAccessibleValidation(): void {
  const flagged = new WeakSet<Element>();
  const announced = new WeakSet<Element>();
  const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
  const dirtyState = new WeakMap<Element, { interacted: boolean; blurred: boolean }>();

  const matchesInvalid = (el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement): boolean => {
    if (supportsUserInvalid) return el.matches(':user-invalid');
    return el.classList.contains('user-invalid-fallback');
  };

  const syncAria = (el: EventTarget | null, announce = false): void => {
    if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement)) {
      return;
    }
    const invalid = matchesInvalid(el);
    if (invalid) {
      if (announce && !announced.has(el) && !(el instanceof HTMLSelectElement)) {
        announceError(el);
        announced.add(el);
      }
      el.setAttribute('aria-invalid', 'true');
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute('aria-invalid') !== 'true') {
      el.setAttribute('aria-invalid', 'false');
      linkError(el, false);
      flagged.delete(el);
      announced.delete(el);
      if (announcedField === el) {
        window.clearTimeout(announceTimer);
        announcer.textContent = '';
      }
    }
  };

  const updateFallback = (el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement): void => {
    const valid = el.validity.valid;
    el.classList.toggle('user-invalid-fallback', !valid);
    el.classList.toggle('user-valid-fallback', valid);
    syncAria(el, !valid);
  };

  document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>('input, textarea, select').forEach((el) => {
    syncAria(el);
  });

  document.addEventListener(
    'blur',
    (e) => {
      const target = e.target;
      if (!supportsUserInvalid && (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement)) {
        const s = dirtyState.get(target) || { interacted: false, blurred: false };
        s.blurred = true;
        dirtyState.set(target, s);
        if (s.interacted) updateFallback(target);
        return;
      }
      syncAria(target, true);
    },
    true,
  );

  document.addEventListener('input', (e) => {
    const target = e.target;
    if (!supportsUserInvalid && (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement)) {
      const s = dirtyState.get(target) || { interacted: false, blurred: false };
      s.interacted = true;
      dirtyState.set(target, s);
      if (s.blurred) updateFallback(target);
      return;
    }
    if (target instanceof HTMLElement && target.hasAttribute('aria-invalid')) {
      syncAria(target);
    }
  });

  document.addEventListener(
    'change',
    (e) => {
      const target = e.target;
      if (!supportsUserInvalid && (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement)) {
        const s = dirtyState.get(target) || { interacted: false, blurred: false };
        s.interacted = true;
        dirtyState.set(target, s);
        if (s.blurred) updateFallback(target);
        return;
      }
      syncAria(target, true);
    },
    true,
  );

  document.addEventListener(
    'invalid',
    (e) => {
      const target = e.target;
      if (target instanceof Element) announced.add(target);
      if (!supportsUserInvalid && (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement)) {
        dirtyState.set(target, { interacted: true, blurred: true });
        updateFallback(target);
        return;
      }
      syncAria(target);
    },
    true,
  );

  document.addEventListener(
    'reset',
    (e) => {
      const form = e.target;
      if (!(form instanceof HTMLFormElement)) return;
      window.setTimeout(() => {
        for (const el of Array.from(form.elements)) {
          if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement) {
            dirtyState.delete(el);
            el.classList.remove('user-invalid-fallback', 'user-valid-fallback');
            syncAria(el);
          }
        }
      });
    },
    true,
  );
}

function renderAsn1Tree(root: Asn1Node): HTMLElement {
  const scroll = document.createElement('div');
  scroll.className = 'tree-scroll';

  const table = document.createElement('table');
  table.className = 'asn1-table';

  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');
  for (const label of ['字段 (GM/T 0009-2012)', 'Tag', '偏移', '长度 (H/L)', '解码说明 / 内容']) {
    const th = document.createElement('th');
    th.textContent = label;
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');

  const appendNode = (node: Asn1Node, depth: number): void => {
    const tr = document.createElement('tr');

    const tdField = document.createElement('td');
    tdField.className = 'asn1-field';
    tdField.style.paddingLeft = `${10 + depth * 18}px`;
    const prefix = depth === 0 ? '' : '└ ';
    tdField.textContent = `${prefix}${node.label}`;
    tr.appendChild(tdField);

    const tdTag = document.createElement('td');
    const tagSpan = document.createElement('span');
    tagSpan.className = 'asn1-tag';
    tagSpan.textContent = `${node.tag_name} (${node.tag_hex})`;
    tdTag.appendChild(tagSpan);
    tr.appendChild(tdTag);

    const tdOffset = document.createElement('td');
    tdOffset.className = 'asn1-num';
    tdOffset.textContent = String(node.offset);
    tr.appendChild(tdOffset);

    const tdLen = document.createElement('td');
    tdLen.className = 'asn1-num';
    tdLen.textContent = `${node.header_len} / ${node.value_len}`;
    tr.appendChild(tdLen);

    const tdVal = document.createElement('td');
    const summary = document.createElement('div');
    summary.className = 'asn1-summary';
    summary.textContent = node.value_summary;
    tdVal.appendChild(summary);
    if (node.value_hex) {
      const hexDiv = document.createElement('div');
      hexDiv.className = 'asn1-hex';
      hexDiv.textContent = node.value_hex;
      tdVal.appendChild(hexDiv);
    }
    tr.appendChild(tdVal);

    tbody.appendChild(tr);

    for (const child of node.children) {
      appendNode(child, depth + 1);
    }
  };

  appendNode(root, 0);
  table.appendChild(tbody);
  scroll.appendChild(table);
  return scroll;
}

async function copyText(text: string, label: string): Promise<void> {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    showToast(`已复制 ${label}`);
  } catch {
    showToast('复制失败，请手动选中复制');
  }
}

function setActiveTab(target: 'generate' | 'verify'): void {
  const tabGen = $<HTMLButtonElement>('tab-generate');
  const tabVer = $<HTMLButtonElement>('tab-verify');
  const panelGen = $('panel-generate');
  const panelVer = $('panel-verify');

  const isGen = target === 'generate';
  tabGen.classList.toggle('active', isGen);
  tabGen.setAttribute('aria-selected', String(isGen));
  tabGen.tabIndex = isGen ? 0 : -1;
  panelGen.hidden = !isGen;

  tabVer.classList.toggle('active', !isGen);
  tabVer.setAttribute('aria-selected', String(!isGen));
  tabVer.tabIndex = !isGen ? 0 : -1;
  panelVer.hidden = isGen;
}

function init(): void {
  if (!isTauri) {
    $('runtime-warning').hidden = false;
  }

  setupAccessibleValidation();

  const tabGen = $<HTMLButtonElement>('tab-generate');
  const tabVer = $<HTMLButtonElement>('tab-verify');
  tabGen.addEventListener('click', () => setActiveTab('generate'));
  tabVer.addEventListener('click', () => setActiveTab('verify'));

  // Keyboard switching for tabs (Left/Right)
  for (const btn of [tabGen, tabVer]) {
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        const next = btn === tabGen ? 'verify' : 'generate';
        setActiveTab(next);
        $(next === 'generate' ? 'tab-generate' : 'tab-verify').focus();
      }
    });
  }

  // Sub-tabs on Generate result
  const subtabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('.subtab-btn'));
  subtabButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.dataset.subtab;
      subtabButtons.forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      for (const name of ['tree', 'hex', 'base64', 'pem']) {
        $(`gen-subtab-${name}`).hidden = name !== key;
      }
    });
  });

  // Inputs & counters
  const extX = $<HTMLInputElement>('ext-pub-x');
  const extY = $<HTMLInputElement>('ext-pub-y');
  const extXCount = $('ext-pub-x-count');
  const extYCount = $('ext-pub-y-count');
  const verifyPriv = $<HTMLInputElement>('verify-ext-priv');
  const verifyPrivCount = $('verify-priv-count');

  extX.addEventListener('input', () => updateHexCounter(extX, extXCount));
  extY.addEventListener('input', () => updateHexCounter(extY, extYCount));
  verifyPriv.addEventListener('input', () => updateHexCounter(verifyPriv, verifyPrivCount));

  // Smart paste on X input: split 128-hex (X||Y) or 130-hex (04||X||Y)
  extX.addEventListener('paste', (e) => {
    const pasted = e.clipboardData?.getData('text') || '';
    const cleaned = stripHex(pasted);
    if (!/^[0-9a-fA-F]+$/.test(cleaned)) return;
    if (cleaned.length === 130 && cleaned.startsWith('04')) {
      e.preventDefault();
      extX.value = cleaned.slice(2, 66).toUpperCase();
      extY.value = cleaned.slice(66, 130).toUpperCase();
      extX.dispatchEvent(new Event('input', { bubbles: true }));
      extY.dispatchEvent(new Event('input', { bubbles: true }));
      showToast('已自动识别 04‖X‖Y 格式并拆分填入 X / Y');
    } else if (cleaned.length === 128) {
      e.preventDefault();
      extX.value = cleaned.slice(0, 64).toUpperCase();
      extY.value = cleaned.slice(64, 128).toUpperCase();
      extX.dispatchEvent(new Event('input', { bubbles: true }));
      extY.dispatchEvent(new Event('input', { bubbles: true }));
      showToast('已自动识别 X‖Y 格式并拆分填入 X / Y');
    }
  });

  // Global copy buttons
  document.addEventListener('click', (e) => {
    const btn = (e.target as HTMLElement | null)?.closest<HTMLButtonElement>('.copy-btn');
    if (!btn) return;
    const targetId = btn.dataset.copyTarget;
    const stateKey = btn.dataset.copyState;
    if (targetId) {
      const text = $(targetId).textContent || '';
      void copyText(text, btn.getAttribute('aria-label')?.replace('复制', '').trim() || '内容');
    } else if (stateKey && lastGenerated) {
      const map: Record<string, [string, string]> = {
        derHex: [formatHexLines(lastGenerated.der_hex, 64), 'DER Hex'],
        derBase64: [lastGenerated.der_base64, 'Base64'],
        derPem: [lastGenerated.der_pem, 'PEM'],
      };
      const entry = map[stateKey];
      if (entry) void copyText(entry[0], entry[1]);
    }
  });

  // Generate test external SM2 keypair
  $('btn-gen-test-key').addEventListener('click', async () => {
    const banner = $('gen-error-banner');
    banner.hidden = true;
    try {
      const kp = await invoke<GeneratedTestKeypair>('generate_test_keypair');
      lastTestKeypair = kp;
      extX.value = kp.public_key_x_hex;
      extY.value = kp.public_key_y_hex;
      extX.dispatchEvent(new Event('input', { bubbles: true }));
      extY.dispatchEvent(new Event('input', { bubbles: true }));
      $('test-priv-display').textContent = kp.private_key_hex;
      $('test-key-callout').hidden = false;
      showToast('已生成测试接收方 SM2 密钥对并填入 X / Y');
    } catch (err) {
      banner.textContent = `生成测试密钥对失败：${String(err)}`;
      banner.hidden = false;
    }
  });

  $('btn-use-test-priv').addEventListener('click', () => {
    if (!lastTestKeypair) return;
    verifyPriv.value = lastTestKeypair.private_key_hex;
    verifyPriv.dispatchEvent(new Event('input', { bubbles: true }));
    setActiveTab('verify');
    showToast('已将测试私钥填入解密校验页');
  });

  // Generate SM2EnvelopedKey form submit
  const genForm = $<HTMLFormElement>('generate-form');
  genForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const banner = $('gen-error-banner');
    banner.hidden = true;

    if (!genForm.checkValidity()) {
      const firstInvalid = genForm.querySelector<HTMLElement>(':invalid');
      firstInvalid?.focus();
      return;
    }

    const submitBtn = $<HTMLButtonElement>('btn-generate');
    submitBtn.disabled = true;
    submitBtn.textContent = '正在生成…';

    try {
      const options: GenerateOptions = {
        sym_alg_oid: $<HTMLSelectElement>('opt-oid').value as 'sm4_ecb' | 'sm4',
        include_alg_null_param: $<HTMLInputElement>('opt-null-param').checked,
        padding: $<HTMLSelectElement>('opt-padding').value as 'no_padding' | 'pkcs7',
      };

      const res = await invoke<EnvelopedKeyResult>('generate_enveloped_key', {
        extXHex: extX.value,
        extYHex: extY.value,
        options,
      });

      lastGenerated = res;
      $('res-der-size').textContent = String(res.der_size);
      $('res-alg-name').textContent = `${res.sym_alg_name} (${res.sym_alg_oid})`;
      $('res-padding-mode').textContent = res.padding_mode;

      $('res-new-d').textContent = res.generated_private_key_d;
      $('res-new-x').textContent = res.generated_public_key_x;
      $('res-new-y').textContent = res.generated_public_key_y;
      $('res-new-pub-uncompressed').textContent = res.generated_public_key_uncompressed;
      $('res-sym-key').textContent = res.symmetric_key_hex;
      $('res-enc-priv').textContent = res.encrypted_private_key_hex;

      $('res-der-hex').textContent = formatHexLines(res.der_hex, 64);
      $('res-der-base64').textContent = res.der_base64;
      $('res-der-pem').textContent = res.der_pem;

      const treeHost = $('gen-subtab-tree');
      treeHost.replaceChildren(renderAsn1Tree(res.asn1_tree));

      $('gen-result').hidden = false;
      showToast(`已生成 ${res.der_size} 字节 SM2EnvelopedKey DER`);
    } catch (err) {
      banner.textContent = String(err);
      banner.hidden = false;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = '生成新 SM2 密钥对并导出 DER';
    }
  });

  genForm.addEventListener('reset', () => {
    window.setTimeout(() => {
      updateHexCounter(extX, extXCount);
      updateHexCounter(extY, extYCount);
      $('gen-error-banner').hidden = true;
      $('test-key-callout').hidden = true;
      $('gen-result').hidden = true;
      lastGenerated = null;
      lastTestKeypair = null;
    });
  });

  // Save DER file
  $('btn-save-der').addEventListener('click', async () => {
    if (!lastGenerated) return;
    const banner = $('gen-error-banner');
    banner.hidden = true;
    const prefix = lastGenerated.generated_public_key_x.slice(0, 8).toLowerCase();
    try {
      const savedPath = await invoke<string | null>('save_der_file', {
        derHex: lastGenerated.der_hex,
        defaultFilename: `sm2_enveloped_key_${prefix}.der`,
      });
      if (savedPath) {
        showToast(`已保存：${savedPath}`);
      }
    } catch (err) {
      banner.textContent = `保存 DER 文件失败：${String(err)}`;
      banner.hidden = false;
    }
  });

  // Send to Verify Tab
  $('btn-send-to-verify').addEventListener('click', () => {
    if (!lastGenerated) return;
    const verInput = $<HTMLTextAreaElement>('verify-der-input');
    verInput.value = formatHexLines(lastGenerated.der_hex, 64);
    $('verify-file-badge').textContent = `来自生成结果 (${lastGenerated.der_size} 字节)`;
    if (lastTestKeypair) {
      verifyPriv.value = lastTestKeypair.private_key_hex;
      updateHexCounter(verifyPriv, verifyPrivCount);
    }
    setActiveTab('verify');
    void runParseOnly();
  });

  // Tab 2: Open DER file
  const verInput = $<HTMLTextAreaElement>('verify-der-input');
  $('btn-open-der').addEventListener('click', async () => {
    const banner = $('verify-error-banner');
    banner.hidden = true;
    try {
      const file = await invoke<OpenedDerFile | null>('open_der_file');
      if (!file) return;
      verInput.value = file.content_mode === 'binary_der' ? file.der_hex : file.text;
      $('verify-file-badge').textContent = `${file.filename} (${file.size} 字节)`;
      showToast(`已载入文件：${file.filename}`);
      await runParseOnly();
    } catch (err) {
      banner.textContent = `打开文件失败：${String(err)}`;
      banner.hidden = false;
    }
  });

  const renderParsedCommon = (parsed: ParsedEnvelopedKey): void => {
    $('ver-der-size').textContent = String(parsed.der_size);
    const curveChip = $('ver-curve-chip');
    curveChip.textContent = parsed.public_key_on_curve ? 'Sm2PublicKey 在曲线上' : 'Sm2PublicKey 曲线校验未通过';
    curveChip.className = `chip ${parsed.public_key_on_curve ? 'chip-ok' : 'chip-err'}`;
    $('verify-tree-container').replaceChildren(renderAsn1Tree(parsed.asn1_tree));
    $('verify-result').hidden = false;
  };

  const runParseOnly = async (): Promise<void> => {
    const banner = $('verify-error-banner');
    const statusBanner = $('verify-status-banner');
    banner.hidden = true;
    $('verify-decrypted-card').hidden = true;

    if (!verInput.value.trim()) {
      verInput.reportValidity();
      verInput.focus();
      return;
    }

    try {
      const parsed = await invoke<ParsedEnvelopedKey>('parse_enveloped_key', {
        input: verInput.value,
      });
      renderParsedCommon(parsed);
      statusBanner.className = 'banner banner-ok';
      statusBanner.textContent = `ASN.1 DER 结构解析成功：${parsed.sym_alg_name} (${parsed.sym_alg_oid}) · ${parsed.detected_padding_hint}`;
    } catch (err) {
      $('verify-result').hidden = true;
      banner.textContent = `解析失败：${String(err)}`;
      banner.hidden = false;
    }
  };

  $('btn-parse-only').addEventListener('click', () => {
    void runParseOnly();
  });

  $('btn-verify-decrypt').addEventListener('click', async () => {
    const banner = $('verify-error-banner');
    const statusBanner = $('verify-status-banner');
    banner.hidden = true;

    if (!verInput.value.trim()) {
      verInput.reportValidity();
      verInput.focus();
      return;
    }
    if (!verifyPriv.value.trim() || !verifyPriv.checkValidity()) {
      verifyPriv.setCustomValidity('');
      if (!verifyPriv.value.trim()) {
        banner.textContent = '请输入外部接收方的 64 位十六进制 SM2 私钥 d 后再执行解密校验。';
        banner.hidden = false;
      } else {
        verifyPriv.reportValidity();
      }
      verifyPriv.focus();
      return;
    }

    try {
      const res = await invoke<VerifyResult>('verify_enveloped_key', {
        input: verInput.value,
        extPrivateKeyHex: verifyPriv.value,
      });
      renderParsedCommon(res.parsed);
      statusBanner.className = `banner ${res.matched ? 'banner-ok' : 'banner-error'}`;
      statusBanner.textContent = `${res.matched ? '✓ ' : '✕ '}${res.message}`;

      $('ver-alg-info').textContent = `${res.parsed.sym_alg_name} (${res.parsed.sym_alg_oid}) / ${res.detected_padding}`;
      $('ver-sym-key').textContent = res.recovered_sym_key_hex;
      $('ver-priv-d').textContent = res.recovered_private_key_d;
      $('ver-pub-x').textContent = res.derived_public_key_x;
      $('ver-pub-y').textContent = res.derived_public_key_y;
      $('verify-decrypted-card').hidden = false;
    } catch (err) {
      $('verify-decrypted-card').hidden = true;
      banner.textContent = `解密校验失败：${String(err)}`;
      banner.hidden = false;
    }
  });

  $('btn-clear-verify').addEventListener('click', () => {
    verInput.value = '';
    verifyPriv.value = '';
    updateHexCounter(verifyPriv, verifyPrivCount);
    $('verify-file-badge').textContent = '';
    $('verify-error-banner').hidden = true;
    $('verify-result').hidden = true;
    $('verify-decrypted-card').hidden = true;
  });
}

init();

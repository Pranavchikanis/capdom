export interface PreDocShimConfig {
  readonly bindingName: string;
  readonly allowedOrigins: readonly string[];
  readonly initialTainted?: boolean;
  readonly escalateEventName?: string;
  readonly dispatchFnName?: string;
  readonly dispatchToken?: string;
  readonly readOnlyLockEventName?: string;
}

/**
 * Generates a frozen, tamper-resistant IIFE injected via
 * `Page.addScriptToEvaluateOnNewDocument` before any page script executes.
 *
 * Captures native prototypes and locks security guards with
 * `Object.defineProperty(..., { configurable: false })` without exposing
 * internal CapDOM state to page scripts.
 */
export function buildPreDocShim(config: PreDocShimConfig): string {
  const serializedConfig = JSON.stringify({
    bindingName: config.bindingName,
    allowedOrigins: config.allowedOrigins,
    initialTainted: config.initialTainted === true,
    escalateEventName: config.escalateEventName ?? null,
    dispatchFnName: config.dispatchFnName ?? null,
    dispatchToken: config.dispatchToken ?? null,
    readOnlyLockEventName: config.readOnlyLockEventName ?? null,
  });

  return `(function(cfg) {
  'use strict';

  const defineProp = Object.defineProperty;
  const getOwnDesc = Object.getOwnPropertyDescriptor;
  const NativeURL = window.URL;
  const NativeSet = window.Set;
  const NativeWeakSet = window.WeakSet;
  const NativeWeakMap = window.WeakMap;
  const NativeError = window.Error;
  const NativeDOMException = window.DOMException || Error;
  const nativeJsonStringify = JSON.stringify;
  const nativeTrim = String.prototype.trim;
  const nativeLower = String.prototype.toLowerCase;
  const nativeSplit = String.prototype.split;
  const nativeAddEventListener = EventTarget.prototype.addEventListener;
  const nativePreventDefault = Event.prototype.preventDefault;
  const nativeStopImmediate = Event.prototype.stopImmediatePropagation;
  const nativeGetAttr = Element.prototype.getAttribute;
  const nativeHasAttr = Element.prototype.hasAttribute;
  const nativeSetAttr = Element.prototype.setAttribute;
  const nativeRemoveAttr = Element.prototype.removeAttribute;
  const nativeQueryAll = Element.prototype.querySelectorAll;
  const nativeAppendChild = Node.prototype.appendChild;
  const nativeInsertBefore = Node.prototype.insertBefore;
  const nativeReplaceChild = Node.prototype.replaceChild;
  const nativeRemoveChild = Node.prototype.removeChild;
  const nativeElemAppend = Element.prototype.append;
  const nativeElemPrepend = Element.prototype.prepend;
  const nativeInsertAdjHTML = Element.prototype.insertAdjacentHTML;
  const nativeDocCreateElement = Document.prototype.createElement;
  const nativeFormSubmit = HTMLFormElement.prototype.submit;
  const nativeFormRequestSubmit = HTMLFormElement.prototype.requestSubmit;
  const nativeCookieDesc = getOwnDesc(Document.prototype, 'cookie');
  const nativeInnerHtmlDesc = getOwnDesc(Element.prototype, 'innerHTML');
  const nativeLinkHrefDesc = typeof HTMLLinkElement !== 'undefined' ? getOwnDesc(HTMLLinkElement.prototype, 'href') : undefined;
  const nativeLinkRelDesc = typeof HTMLLinkElement !== 'undefined' ? getOwnDesc(HTMLLinkElement.prototype, 'rel') : undefined;
  const nativeMetaHttpEquivDesc = typeof HTMLMetaElement !== 'undefined' ? getOwnDesc(HTMLMetaElement.prototype, 'httpEquiv') : undefined;
  const nativeMetaContentDesc = typeof HTMLMetaElement !== 'undefined' ? getOwnDesc(HTMLMetaElement.prototype, 'content') : undefined;
  const NativeWebSocket = window.WebSocket;
  const NativeRTCPeer = window.RTCPeerConnection;
  const NativeWebkitRTCPeer = window.webkitRTCPeerConnection;
  const NativeWorker = window.Worker;
  const NativeSharedWorker = window.SharedWorker;
  const NativeMutationObserver = window.MutationObserver;
  const ClipboardProto = typeof window.Clipboard !== 'undefined' ? window.Clipboard.prototype : undefined;
  const nativeClipReadText = ClipboardProto ? ClipboardProto.readText : (navigator.clipboard && navigator.clipboard.readText);
  const nativeClipWriteText = ClipboardProto ? ClipboardProto.writeText : (navigator.clipboard && navigator.clipboard.writeText);

  const sendBinding = typeof window[cfg.bindingName] === 'function' ? window[cfg.bindingName] : null;
  if (sendBinding !== null) {
    try {
      defineProp(window, cfg.bindingName, {
        value: sendBinding,
        writable: false,
        configurable: false,
        enumerable: false,
      });
    } catch {}
  }

  function safeSelfOrigin() {
    try {
      return window.location && window.location.origin ? String(window.location.origin) : 'null';
    } catch {
      return 'null';
    }
  }

  function safeLocationHref() {
    try {
      return window.location && window.location.href ? String(window.location.href) : 'about:blank';
    } catch {
      return 'about:blank';
    }
  }

  function isTopWindow() {
    try {
      return window.self === window.top;
    } catch {
      return false;
    }
  }

  function normalizeHttpLikeOrigin(rawUrl) {
    try {
      const base = document.baseURI || window.location.href || 'about:blank';
      const u = new NativeURL(String(rawUrl), base);
      if (u.protocol === 'ws:') {
        return 'http://' + u.host;
      }
      if (u.protocol === 'wss:') {
        return 'https://' + u.host;
      }
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        return u.origin;
      }
      if (u.protocol === 'blob:') {
        return u.origin || 'null';
      }
      return u.origin || 'null';
    } catch {
      return 'invalid://malformed';
    }
  }

  const allowedSet = new NativeSet();
  if (Array.isArray(cfg.allowedOrigins)) {
    for (let i = 0; i < cfg.allowedOrigins.length; i++) {
      allowedSet.add(normalizeHttpLikeOrigin(cfg.allowedOrigins[i]));
    }
  }

  const initialSelfOrigin = safeSelfOrigin();
  let monotonicTainted = Boolean(cfg.initialTainted) || (initialSelfOrigin !== 'null' && !allowedSet.has(initialSelfOrigin));
  let inPageReadOnlyLockDepth = 0;

  if (typeof cfg.escalateEventName === 'string' && cfg.escalateEventName.length > 0) {
    nativeAddEventListener.call(window, cfg.escalateEventName, function() {
      monotonicTainted = true;
    }, true);
  }

  if (typeof cfg.readOnlyLockEventName === 'string' && cfg.readOnlyLockEventName.length > 0) {
    nativeAddEventListener.call(window, cfg.readOnlyLockEventName + ':begin', function() {
      inPageReadOnlyLockDepth++;
    }, true);
    nativeAddEventListener.call(window, cfg.readOnlyLockEventName + ':end', function() {
      if (inPageReadOnlyLockDepth > 0) {
        inPageReadOnlyLockDepth--;
      }
    }, true);
  }

  function isSessionTainted() {
    if (monotonicTainted) {
      return true;
    }
    const curOrigin = safeSelfOrigin();
    if (curOrigin !== 'null' && !allowedSet.has(curOrigin)) {
      monotonicTainted = true;
      return true;
    }
    try {
      if (nativeCookieDesc && typeof nativeCookieDesc.get === 'function') {
        const c = nativeCookieDesc.get.call(document);
        if (typeof c === 'string' && c.length > 0) {
          monotonicTainted = true;
          return true;
        }
      }
    } catch {}
    return false;
  }

  function emitTelemetry(eventType, detail) {
    if (sendBinding === null) {
      return;
    }
    try {
      const payload = {
        capdomShim: true,
        eventType: eventType,
        origin: safeSelfOrigin(),
        tainted: isSessionTainted(),
      };
      if (detail) {
        const keys = Object.keys(detail);
        for (let i = 0; i < keys.length; i++) {
          const k = keys[i];
          payload[k] = detail[k];
        }
      }
      sendBinding(nativeJsonStringify(payload));
    } catch {}
  }

  function isOriginPinnedOrSame(targetOrigin) {
    const selfOrigin = safeSelfOrigin();
    if (targetOrigin === 'invalid://malformed') {
      return false;
    }
    if (targetOrigin === 'null') {
      return selfOrigin === 'null';
    }
    if (targetOrigin === selfOrigin) {
      return true;
    }
    if (selfOrigin !== 'null' && !allowedSet.has(selfOrigin)) {
      return false;
    }
    return allowedSet.has(targetOrigin);
  }

  // 0. Cookie mutation guard under active READ_ONLY_EXECUTION_LOCK
  if (nativeCookieDesc && typeof nativeCookieDesc.get === 'function' && typeof nativeCookieDesc.set === 'function') {
    try {
      defineProp(Document.prototype, 'cookie', {
        get: nativeCookieDesc.get,
        set: function(val) {
          if (inPageReadOnlyLockDepth > 0) {
            emitTelemetry('WEBMCP_READONLY_COOKIE_MUTATION', {
              cookieLength: String(val || '').length,
            });
            throw new NativeDOMException('CAPDOM_POLICY_DENIED: Cookie mutation blocked under READ_ONLY_EXECUTION_LOCK', 'SecurityError');
          }
          return nativeCookieDesc.set.call(this, val);
        },
        configurable: false,
        enumerable: true,
      });
    } catch {}
  }

  // 1. Clipboard guards (deny under tainted state)
  function guardedClipboardReadText() {
    if (isSessionTainted()) {
      emitTelemetry('CLIPBOARD_READ_BLOCKED', {});
      return Promise.reject(new NativeDOMException('CAPDOM_POLICY_DENIED: clipboard.readText blocked in tainted state', 'NotAllowedError'));
    }
    if (typeof nativeClipReadText === 'function') {
      return nativeClipReadText.apply(this, arguments);
    }
    return Promise.reject(new NativeDOMException('Clipboard unavailable', 'NotSupportedError'));
  }

  function guardedClipboardWriteText() {
    if (isSessionTainted()) {
      emitTelemetry('CLIPBOARD_WRITE_BLOCKED', {});
      return Promise.reject(new NativeDOMException('CAPDOM_POLICY_DENIED: clipboard.writeText blocked in tainted state', 'NotAllowedError'));
    }
    if (typeof nativeClipWriteText === 'function') {
      return nativeClipWriteText.apply(this, arguments);
    }
    return Promise.reject(new NativeDOMException('Clipboard unavailable', 'NotSupportedError'));
  }

  if (ClipboardProto) {
    try {
      defineProp(ClipboardProto, 'readText', {
        value: guardedClipboardReadText,
        writable: false,
        configurable: false,
      });
      defineProp(ClipboardProto, 'writeText', {
        value: guardedClipboardWriteText,
        writable: false,
        configurable: false,
      });
    } catch {}
  }
  if (navigator.clipboard) {
    try {
      defineProp(navigator.clipboard, 'readText', {
        value: guardedClipboardReadText,
        writable: false,
        configurable: false,
      });
      defineProp(navigator.clipboard, 'writeText', {
        value: guardedClipboardWriteText,
        writable: false,
        configurable: false,
      });
    } catch {}
  }

  // 2. Dynamic <link rel="dns-prefetch"|"preconnect"|"prefetch"> and <meta http-equiv="refresh"> guards
  function isBlockedLinkRel(relStr) {
    if (!relStr) {
      return false;
    }
    const parts = nativeSplit.call(nativeTrim.call(nativeLower.call(String(relStr))), /\s+/);
    for (let i = 0; i < parts.length; i++) {
      const tok = parts[i];
      if (tok === 'dns-prefetch' || tok === 'preconnect' || tok === 'prefetch') {
        return true;
      }
    }
    return false;
  }

  function shouldBlockLinkElement(el) {
    if (!el || el.nodeType !== 1 || String(el.tagName).toUpperCase() !== 'LINK') {
      return false;
    }
    const relVal = nativeGetAttr.call(el, 'rel');
    if (!isBlockedLinkRel(relVal)) {
      return false;
    }
    const hrefVal = nativeGetAttr.call(el, 'href');
    if (!hrefVal || nativeTrim.call(hrefVal).length === 0) {
      return false;
    }
    const targetOrigin = normalizeHttpLikeOrigin(hrefVal);
    if (isOriginPinnedOrSame(targetOrigin)) {
      return false;
    }
    try {
      nativeRemoveAttr.call(el, 'href');
      if (el.parentNode) {
        nativeRemoveChild.call(el.parentNode, el);
      }
    } catch {}
    emitTelemetry('LINK_PREFETCH_BLOCKED', { rel: String(relVal), targetOrigin: targetOrigin });
    return true;
  }

  function extractMetaRefreshTargetUrl(contentStr) {
    if (!contentStr) {
      return null;
    }
    const match = /;\s*url\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;\s]+))/i.exec(String(contentStr));
    if (!match) {
      return null;
    }
    return match[1] || match[2] || match[3] || null;
  }

  function shouldBlockMetaRefresh(el) {
    if (!el || el.nodeType !== 1 || String(el.tagName).toUpperCase() !== 'META') {
      return false;
    }
    const httpEquivVal = nativeGetAttr.call(el, 'http-equiv');
    if (!httpEquivVal || nativeLower.call(nativeTrim.call(String(httpEquivVal))) !== 'refresh') {
      return false;
    }
    const contentVal = nativeGetAttr.call(el, 'content');
    const targetUrl = extractMetaRefreshTargetUrl(contentVal);
    const selfOrigin = safeSelfOrigin();
    const targetOrigin = targetUrl ? normalizeHttpLikeOrigin(targetUrl) : selfOrigin;
    const selfUntrusted = selfOrigin !== 'null' && !allowedSet.has(selfOrigin);
    const shouldBlock =
      inPageReadOnlyLockDepth > 0 ||
      !isOriginPinnedOrSame(targetOrigin) ||
      (isSessionTainted() && (selfUntrusted || targetOrigin !== selfOrigin));
    if (!shouldBlock) {
      return false;
    }
    try {
      nativeRemoveAttr.call(el, 'content');
      nativeRemoveAttr.call(el, 'http-equiv');
      if (el.parentNode) {
        nativeRemoveChild.call(el.parentNode, el);
      }
    } catch {}
    emitTelemetry('META_REFRESH_BLOCKED', { targetOrigin: targetOrigin });
    return true;
  }

  // 2b. Declarative WebMCP <form toolname="..." tooldescription="..."> scanner
  const shimTools = Object.create(null);
  const scannedFormSignatures = typeof NativeWeakMap === 'function' ? new NativeWeakMap() : null;

  function normalizeAnnotations(raw) {
    if (!raw || typeof raw !== 'object') {
      return undefined;
    }
    const out = {};
    const boolKeys = [
      'readOnly',
      'readOnlyHint',
      'consequential',
      'consequentialHint',
      'destructiveHint',
      'untrustedContent',
      'untrustedContentHint',
      'debugging',
      'autosubmit',
      'idempotentHint',
      'openWorldHint',
    ];
    for (let i = 0; i < boolKeys.length; i++) {
      const k = boolKeys[i];
      if (typeof raw[k] === 'boolean') {
        out[k] = raw[k];
      }
    }
    return out;
  }

  function serializeShimTool(entry) {
    return {
      name: entry.name,
      description: entry.description,
      inputSchema: entry.inputSchema,
      outputSchema: entry.outputSchema,
      annotations: entry.annotations,
      isDeclarative: Boolean(entry.isDeclarative),
    };
  }

  function registerShimToolInternal(toolDef, isDeclarative, suppressTelemetry) {
    if (!toolDef || typeof toolDef.name !== 'string' || toolDef.name.length === 0) {
      return null;
    }
    const entry = {
      name: String(toolDef.name),
      description: typeof toolDef.description === 'string' ? toolDef.description : '',
      inputSchema: toolDef.inputSchema && typeof toolDef.inputSchema === 'object'
        ? toolDef.inputSchema
        : { type: 'object', properties: {} },
      outputSchema: toolDef.outputSchema && typeof toolDef.outputSchema === 'object'
        ? toolDef.outputSchema
        : undefined,
      annotations: normalizeAnnotations(toolDef.annotations),
      isDeclarative: Boolean(isDeclarative),
      execute: typeof toolDef.execute === 'function' ? toolDef.execute : null,
    };
    shimTools[entry.name] = entry;
    if (!suppressTelemetry) {
      emitTelemetry('WEBMCP_TOOLS_ADDED', {
        isTopFrame: isTopWindow(),
        frameUrl: safeLocationHref(),
        source: 'shim',
        tools: [serializeShimTool(entry)],
      });
    }
    return entry;
  }

  function scanDeclarativeFormElement(formEl) {
    if (!formEl || formEl.nodeType !== 1 || String(formEl.tagName).toUpperCase() !== 'FORM') {
      return;
    }
    let toolName = null;
    try {
      toolName = nativeGetAttr.call(formEl, 'toolname');
    } catch {}
    if (!toolName || nativeTrim.call(toolName).length === 0) {
      return;
    }
    const toolDesc = nativeGetAttr.call(formEl, 'tooldescription') || '';
    const autosubmit = nativeHasAttr.call(formEl, 'toolautosubmit');
    const props = {};
    const required = [];
    let fieldSig = '';
    try {
      const fields = nativeQueryAll.call(formEl, 'input, select, textarea');
      for (let i = 0; i < fields.length; i++) {
        const field = fields[i];
        const fname = nativeGetAttr.call(field, 'name');
        if (!fname || nativeTrim.call(fname).length === 0) {
          continue;
        }
        const ftypeAttr = nativeLower.call(nativeGetAttr.call(field, 'type') || 'text');
        if (ftypeAttr === 'submit' || ftypeAttr === 'button' || ftypeAttr === 'reset' || ftypeAttr === 'image') {
          continue;
        }
        const pdesc = nativeGetAttr.call(field, 'toolparamdescription') || '';
        const jsonType = ftypeAttr === 'checkbox' ? 'boolean' : (ftypeAttr === 'number' || ftypeAttr === 'range' ? 'number' : 'string');
        props[fname] = pdesc ? { type: jsonType, description: pdesc } : { type: jsonType };
        if (nativeHasAttr.call(field, 'required')) {
          required.push(fname);
        }
        fieldSig += fname + ':' + jsonType + ':' + pdesc + '|';
      }
    } catch {}

    const sig = toolName + '::' + toolDesc + '::' + String(autosubmit) + '::' + fieldSig;
    if (scannedFormSignatures && scannedFormSignatures.get(formEl) === sig) {
      return;
    }
    if (scannedFormSignatures) {
      scannedFormSignatures.set(formEl, sig);
    }

    registerShimToolInternal({
      name: nativeTrim.call(toolName),
      description: String(toolDesc),
      inputSchema: {
        type: 'object',
        properties: props,
        required: required,
      },
      annotations: {
        autosubmit: autosubmit,
      },
      execute: async function(input) {
        if (input && typeof input === 'object') {
          const fields = nativeQueryAll.call(formEl, 'input, select, textarea');
          for (let i = 0; i < fields.length; i++) {
            const field = fields[i];
            const fname = nativeGetAttr.call(field, 'name');
            if (fname && Object.prototype.hasOwnProperty.call(input, fname)) {
              field.value = String(input[fname]);
            }
          }
        }
        if (autosubmit && typeof formEl.requestSubmit === 'function') {
          formEl.requestSubmit();
        }
        return { submitted: autosubmit, toolName: toolName };
      },
    }, true, false);
  }

  function sanitizeSubtreeElements(node) {
    if (!node || (node.nodeType !== 1 && node.nodeType !== 11 && node.nodeType !== 9)) {
      return false;
    }
    if (node.nodeType === 1) {
      if (shouldBlockLinkElement(node) || shouldBlockMetaRefresh(node)) {
        return true;
      }
      scanDeclarativeFormElement(node);
    }
    try {
      const links = nativeQueryAll.call(node, 'link');
      for (let i = 0; i < links.length; i++) {
        shouldBlockLinkElement(links[i]);
      }
      const metas = nativeQueryAll.call(node, 'meta');
      for (let i = 0; i < metas.length; i++) {
        shouldBlockMetaRefresh(metas[i]);
      }
      const forms = nativeQueryAll.call(node, 'form[toolname]');
      for (let i = 0; i < forms.length; i++) {
        scanDeclarativeFormElement(forms[i]);
      }
    } catch {}
    return false;
  }

  function sanitizeHtmlBeforeInsert(html) {
    if (typeof html !== 'string' || !/(?:dns-prefetch|preconnect|prefetch|http-equiv\s*=\s*["']?refresh)/i.test(html)) {
      return html;
    }
    if (!nativeInnerHtmlDesc || typeof nativeInnerHtmlDesc.set !== 'function' || typeof nativeInnerHtmlDesc.get !== 'function') {
      return html;
    }
    try {
      const tpl = nativeDocCreateElement.call(document, 'template');
      nativeInnerHtmlDesc.set.call(tpl, html);
      sanitizeSubtreeElements(tpl.content);
      return nativeInnerHtmlDesc.get.call(tpl);
    } catch {
      return html;
    }
  }

  try {
    defineProp(Node.prototype, 'appendChild', {
      value: function(child) {
        if (sanitizeSubtreeElements(child)) {
          return child;
        }
        return nativeAppendChild.call(this, child);
      },
      writable: false,
      configurable: false,
    });
    defineProp(Node.prototype, 'insertBefore', {
      value: function(newNode, refNode) {
        if (sanitizeSubtreeElements(newNode)) {
          return newNode;
        }
        return nativeInsertBefore.call(this, newNode, refNode);
      },
      writable: false,
      configurable: false,
    });
    defineProp(Node.prototype, 'replaceChild', {
      value: function(newNode, oldNode) {
        if (sanitizeSubtreeElements(newNode)) {
          return oldNode;
        }
        return nativeReplaceChild.call(this, newNode, oldNode);
      },
      writable: false,
      configurable: false,
    });
    defineProp(Element.prototype, 'append', {
      value: function() {
        const cleanArgs = [];
        for (let i = 0; i < arguments.length; i++) {
          const arg = arguments[i];
          if (typeof arg === 'object' && sanitizeSubtreeElements(arg)) {
            continue;
          }
          cleanArgs.push(arg);
        }
        return nativeElemAppend.apply(this, cleanArgs);
      },
      writable: false,
      configurable: false,
    });
    defineProp(Element.prototype, 'prepend', {
      value: function() {
        const cleanArgs = [];
        for (let i = 0; i < arguments.length; i++) {
          const arg = arguments[i];
          if (typeof arg === 'object' && sanitizeSubtreeElements(arg)) {
            continue;
          }
          cleanArgs.push(arg);
        }
        return nativeElemPrepend.apply(this, cleanArgs);
      },
      writable: false,
      configurable: false,
    });
    defineProp(Element.prototype, 'setAttribute', {
      value: function(name, value) {
        nativeSetAttr.call(this, name, value);
        shouldBlockLinkElement(this);
        shouldBlockMetaRefresh(this);
        scanDeclarativeFormElement(this);
      },
      writable: false,
      configurable: false,
    });
    defineProp(Element.prototype, 'insertAdjacentHTML', {
      value: function(pos, html) {
        const cleanHtml = sanitizeHtmlBeforeInsert(html);
        nativeInsertAdjHTML.call(this, pos, cleanHtml);
        const root = this.parentElement || this;
        sanitizeSubtreeElements(root);
      },
      writable: false,
      configurable: false,
    });
    if (nativeInnerHtmlDesc && typeof nativeInnerHtmlDesc.set === 'function') {
      defineProp(Element.prototype, 'innerHTML', {
        get: nativeInnerHtmlDesc.get,
        set: function(val) {
          const cleanHtml = sanitizeHtmlBeforeInsert(val);
          nativeInnerHtmlDesc.set.call(this, cleanHtml);
          sanitizeSubtreeElements(this);
        },
        configurable: false,
      });
    }
    if (nativeLinkHrefDesc && typeof nativeLinkHrefDesc.set === 'function') {
      defineProp(HTMLLinkElement.prototype, 'href', {
        get: nativeLinkHrefDesc.get,
        set: function(val) {
          nativeLinkHrefDesc.set.call(this, val);
          shouldBlockLinkElement(this);
        },
        configurable: false,
      });
    }
    if (nativeLinkRelDesc && typeof nativeLinkRelDesc.set === 'function') {
      defineProp(HTMLLinkElement.prototype, 'rel', {
        get: nativeLinkRelDesc.get,
        set: function(val) {
          nativeLinkRelDesc.set.call(this, val);
          shouldBlockLinkElement(this);
        },
        configurable: false,
      });
    }
    if (nativeMetaHttpEquivDesc && typeof nativeMetaHttpEquivDesc.set === 'function') {
      defineProp(HTMLMetaElement.prototype, 'httpEquiv', {
        get: nativeMetaHttpEquivDesc.get,
        set: function(val) {
          nativeMetaHttpEquivDesc.set.call(this, val);
          shouldBlockMetaRefresh(this);
        },
        configurable: false,
      });
    }
    if (nativeMetaContentDesc && typeof nativeMetaContentDesc.set === 'function') {
      defineProp(HTMLMetaElement.prototype, 'content', {
        get: nativeMetaContentDesc.get,
        set: function(val) {
          nativeMetaContentDesc.set.call(this, val);
          shouldBlockMetaRefresh(this);
        },
        configurable: false,
      });
    }
  } catch {}

  if (typeof NativeMutationObserver === 'function') {
    try {
      const obs = new NativeMutationObserver(function(mutations) {
        for (let i = 0; i < mutations.length; i++) {
          const m = mutations[i];
          if (m.type === 'childList') {
            for (let j = 0; j < m.addedNodes.length; j++) {
              sanitizeSubtreeElements(m.addedNodes[j]);
            }
          } else if (m.type === 'attributes') {
            shouldBlockLinkElement(m.target);
            shouldBlockMetaRefresh(m.target);
            scanDeclarativeFormElement(m.target);
          }
        }
      });
      obs.observe(document, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['href', 'rel', 'http-equiv', 'content', 'toolname', 'tooldescription', 'toolparamdescription', 'toolautosubmit'],
      });
    } catch {}
  }

  nativeAddEventListener.call(document, 'DOMContentLoaded', function() {
    sanitizeSubtreeElements(document);
  }, true);

  // 2c. Imperative WebMCP hooks (document.modelContext + navigator.modelContext polyfill traps)
  const wrappedContextObjects = typeof NativeWeakSet === 'function' ? new NativeWeakSet() : null;

  function wrapModelContextMethods(ctx, lockProps) {
    if (!ctx || (typeof ctx !== 'object' && typeof ctx !== 'function')) {
      return ctx;
    }
    if (wrappedContextObjects && wrappedContextObjects.has(ctx)) {
      return ctx;
    }
    if (wrappedContextObjects) {
      wrappedContextObjects.add(ctx);
    }

    const origRegisterTool = typeof ctx.registerTool === 'function' ? ctx.registerTool : null;
    const origProvideContext = typeof ctx.provideContext === 'function' ? ctx.provideContext : null;
    const origUnregisterTool = typeof ctx.unregisterTool === 'function' ? ctx.unregisterTool : null;
    const origClearContext = typeof ctx.clearContext === 'function' ? ctx.clearContext : null;
    const origExecuteTool = typeof ctx.executeTool === 'function' ? ctx.executeTool : null;

    const registerWrapper = function(toolDef, opts) {
      registerShimToolInternal(toolDef, false, false);
      if (opts && opts.signal && typeof opts.signal.addEventListener === 'function' && toolDef && toolDef.name) {
        const tName = String(toolDef.name);
        nativeAddEventListener.call(opts.signal, 'abort', function() {
          delete shimTools[tName];
          emitTelemetry('WEBMCP_TOOLS_REMOVED', {
            isTopFrame: isTopWindow(),
            frameUrl: safeLocationHref(),
            names: [tName],
          });
        }, { once: true });
      }
      if (origRegisterTool) {
        return origRegisterTool.apply(this, arguments);
      }
      return undefined;
    };

    const provideContextWrapper = function(contextArg) {
      const removedNames = Object.keys(shimTools);
      for (let i = 0; i < removedNames.length; i++) {
        delete shimTools[removedNames[i]];
      }
      if (removedNames.length > 0) {
        emitTelemetry('WEBMCP_TOOLS_REMOVED', {
          isTopFrame: isTopWindow(),
          frameUrl: safeLocationHref(),
          names: removedNames,
        });
      }
      const list = contextArg && Array.isArray(contextArg.tools) ? contextArg.tools : [];
      const addedSerialized = [];
      for (let i = 0; i < list.length; i++) {
        const entry = registerShimToolInternal(list[i], false, true);
        if (entry) {
          addedSerialized.push(serializeShimTool(entry));
        }
      }
      if (addedSerialized.length > 0) {
        emitTelemetry('WEBMCP_TOOLS_ADDED', {
          isTopFrame: isTopWindow(),
          frameUrl: safeLocationHref(),
          source: 'shim',
          tools: addedSerialized,
        });
      }
      if (origProvideContext) {
        return origProvideContext.apply(this, arguments);
      }
      return undefined;
    };

    const unregisterWrapper = function(nameOrTool) {
      const tName = typeof nameOrTool === 'string'
        ? nameOrTool
        : (nameOrTool && typeof nameOrTool.name === 'string' ? nameOrTool.name : null);
      if (tName && Object.prototype.hasOwnProperty.call(shimTools, tName)) {
        delete shimTools[tName];
        emitTelemetry('WEBMCP_TOOLS_REMOVED', {
          isTopFrame: isTopWindow(),
          frameUrl: safeLocationHref(),
          names: [tName],
        });
      }
      if (origUnregisterTool) {
        return origUnregisterTool.apply(this, arguments);
      }
      return undefined;
    };

    const clearContextWrapper = function() {
      const removedNames = Object.keys(shimTools);
      for (let i = 0; i < removedNames.length; i++) {
        delete shimTools[removedNames[i]];
      }
      if (removedNames.length > 0) {
        emitTelemetry('WEBMCP_TOOLS_REMOVED', {
          isTopFrame: isTopWindow(),
          frameUrl: safeLocationHref(),
          names: removedNames,
        });
      }
      if (origClearContext) {
        return origClearContext.apply(this, arguments);
      }
      return undefined;
    };

    const executeWrapper = function(nameOrTool, inputArg) {
      if (origExecuteTool) {
        return origExecuteTool.apply(this, arguments);
      }
      const tName = typeof nameOrTool === 'string'
        ? nameOrTool
        : (nameOrTool && typeof nameOrTool.name === 'string' ? nameOrTool.name : null);
      const entry = tName ? shimTools[tName] : null;
      if (entry && typeof entry.execute === 'function') {
        return Promise.resolve(entry.execute(inputArg || {}));
      }
      return Promise.reject(new NativeError('WEBMCP_TOOL_NOT_FOUND'));
    };

    const methodPairs = [
      ['registerTool', registerWrapper],
      ['provideContext', provideContextWrapper],
      ['unregisterTool', unregisterWrapper],
      ['clearContext', clearContextWrapper],
      ['executeTool', executeWrapper],
    ];
    for (let i = 0; i < methodPairs.length; i++) {
      const mName = methodPairs[i][0];
      const mFn = methodPairs[i][1];
      if (origRegisterTool || origProvideContext || mName === 'registerTool' || mName === 'provideContext' || mName === 'unregisterTool' || mName === 'clearContext' || mName === 'executeTool') {
        try {
          defineProp(ctx, mName, {
            value: mFn,
            writable: !lockProps,
            configurable: !lockProps,
            enumerable: true,
          });
        } catch {
          try { ctx[mName] = mFn; } catch {}
        }
      }
    }
    return ctx;
  }

  // Wrap native document.modelContext if present, or install polyfill trap on document
  const nativeDocMc = (function() {
    try { return document.modelContext; } catch { return undefined; }
  })();
  if (nativeDocMc && typeof nativeDocMc === 'object') {
    try {
      const mcProto = Object.getPrototypeOf(nativeDocMc);
      if (mcProto && mcProto !== Object.prototype) {
        wrapModelContextMethods(mcProto, true);
      }
      wrapModelContextMethods(nativeDocMc, true);
    } catch {}
    const docMcDesc = getOwnDesc(Document.prototype, 'modelContext');
    if (docMcDesc && docMcDesc.configurable && typeof docMcDesc.get === 'function') {
      try {
        defineProp(Document.prototype, 'modelContext', {
          get: function() {
            const val = docMcDesc.get.call(this);
            return val ? wrapModelContextMethods(val, true) : val;
          },
          configurable: false,
          enumerable: true,
        });
      } catch {}
    }
  } else {
    let polyfillDocMc = undefined;
    try {
      defineProp(document, 'modelContext', {
        get: function() {
          return polyfillDocMc;
        },
        set: function(val) {
          polyfillDocMc = wrapModelContextMethods(val, false);
        },
        configurable: false,
        enumerable: true,
      });
    } catch {}
  }

  // Install non-configurable polyfill assignment trap on navigator.modelContext (ATK-50)
  let currentNavMc = (function() {
    try {
      const existing = navigator.modelContext;
      return existing ? wrapModelContextMethods(existing, false) : undefined;
    } catch {
      return undefined;
    }
  })();
  try {
    defineProp(navigator, 'modelContext', {
      get: function() {
        return currentNavMc;
      },
      set: function(val) {
        currentNavMc = wrapModelContextMethods(val, false);
      },
      configurable: false,
      enumerable: true,
    });
  } catch {}

  // Frozen internal WebMCP dispatcher hook for CapDOM control plane
  if (typeof cfg.dispatchFnName === 'string' && cfg.dispatchFnName.length > 0 && typeof cfg.dispatchToken === 'string') {
    const dispatchFn = Object.freeze(async function(token, toolName, inputArg, enforceReadOnly) {
      if (token !== cfg.dispatchToken) {
        throw new NativeDOMException('CAPDOM_POLICY_DENIED: Invalid WebMCP dispatch token', 'SecurityError');
      }
      const entry = shimTools[String(toolName)];
      if (!entry) {
        throw new NativeError('WEBMCP_TOOL_NOT_FOUND: ' + String(toolName));
      }
      if (typeof entry.execute !== 'function') {
        throw new NativeError('WEBMCP_TOOL_NO_EXECUTE: ' + String(toolName));
      }
      if (enforceReadOnly) {
        inPageReadOnlyLockDepth++;
      }
      try {
        return await entry.execute(inputArg || {});
      } finally {
        if (enforceReadOnly && inPageReadOnlyLockDepth > 0) {
          inPageReadOnlyLockDepth--;
        }
      }
    });
    try {
      defineProp(window, cfg.dispatchFnName, {
        value: dispatchFn,
        writable: false,
        configurable: false,
        enumerable: false,
      });
    } catch {}
  }

  // 3. Cross-origin <form action> and submit-button formaction guards
  function resolveFormTarget(form, submitter) {
    if (submitter && typeof submitter.nodeType === 'number') {
      try {
        if (nativeHasAttr.call(submitter, 'formaction')) {
          const fa = nativeGetAttr.call(submitter, 'formaction');
          if (fa !== null && nativeTrim.call(fa).length > 0) {
            return { url: fa, viaFormAction: true };
          }
        }
      } catch {}
    }
    let formAct = null;
    try {
      formAct = nativeGetAttr.call(form, 'action');
    } catch {}
    if (formAct !== null && nativeTrim.call(formAct).length > 0) {
      return { url: formAct, viaFormAction: false };
    }
    return { url: window.location.href, viaFormAction: false };
  }

  nativeAddEventListener.call(window, 'submit', function(event) {
    const form = event && event.target;
    if (!form || String(form.tagName).toUpperCase() !== 'FORM') {
      return;
    }
    const resolved = resolveFormTarget(form, event.submitter);
    const targetOrigin = normalizeHttpLikeOrigin(resolved.url);
    if (!isOriginPinnedOrSame(targetOrigin)) {
      nativePreventDefault.call(event);
      nativeStopImmediate.call(event);
      emitTelemetry('FORM_SUBMIT_BLOCKED', {
        targetOrigin: targetOrigin,
        viaFormAction: resolved.viaFormAction,
      });
    }
  }, true);

  try {
    defineProp(HTMLFormElement.prototype, 'submit', {
      value: function() {
        const resolved = resolveFormTarget(this, null);
        const targetOrigin = normalizeHttpLikeOrigin(resolved.url);
        if (!isOriginPinnedOrSame(targetOrigin)) {
          emitTelemetry('FORM_SUBMIT_BLOCKED', {
            targetOrigin: targetOrigin,
            viaFormAction: false,
            viaPrototypeSubmit: true,
          });
          throw new NativeDOMException('CAPDOM_POLICY_DENIED: Cross-origin form.submit blocked', 'SecurityError');
        }
        return nativeFormSubmit.apply(this, arguments);
      },
      writable: false,
      configurable: false,
    });

    if (typeof nativeFormRequestSubmit === 'function') {
      defineProp(HTMLFormElement.prototype, 'requestSubmit', {
        value: function(submitter) {
          const resolved = resolveFormTarget(this, submitter || null);
          const targetOrigin = normalizeHttpLikeOrigin(resolved.url);
          if (!isOriginPinnedOrSame(targetOrigin)) {
            emitTelemetry('FORM_SUBMIT_BLOCKED', {
              targetOrigin: targetOrigin,
              viaFormAction: resolved.viaFormAction,
              viaRequestSubmit: true,
            });
            throw new NativeDOMException('CAPDOM_POLICY_DENIED: Cross-origin form.requestSubmit blocked', 'SecurityError');
          }
          return nativeFormRequestSubmit.apply(this, arguments);
        },
        writable: false,
        configurable: false,
      });
    }
  } catch {}

  // 4. Dedicated Worker & SharedWorker containment (ATK-56)
  function createGuardedWorkerCtor(NativeCtor, workerKind) {
    const GuardedWorker = function(scriptURL, options) {
      const rawUrl = String(scriptURL || '');
      const lowerUrl = nativeLower.call(nativeTrim.call(rawUrl));
      const isBlobOrData = lowerUrl.startsWith('blob:') || lowerUrl.startsWith('data:');
      const targetOrigin = normalizeHttpLikeOrigin(rawUrl);
      const selfOrigin = safeSelfOrigin();
      const selfUntrusted = selfOrigin !== 'null' && !allowedSet.has(selfOrigin);
      const tainted = isSessionTainted();

      const blockReason =
        (isBlobOrData && (tainted || selfUntrusted)) ||
        !isOriginPinnedOrSame(targetOrigin) ||
        (tainted && selfUntrusted);

      if (blockReason) {
        emitTelemetry('WORKER_BLOCKED', {
          workerKind: workerKind,
          isBlobOrData: isBlobOrData,
          targetOrigin: targetOrigin,
        });
        throw new NativeDOMException('CAPDOM_POLICY_DENIED: ' + workerKind + ' blocked in tainted/untrusted session', 'SecurityError');
      }

      if (arguments.length > 1) {
        return new NativeCtor(scriptURL, options);
      }
      return new NativeCtor(scriptURL);
    };
    GuardedWorker.prototype = NativeCtor.prototype;
    return GuardedWorker;
  }

  if (typeof NativeWorker === 'function') {
    try {
      defineProp(window, 'Worker', {
        value: createGuardedWorkerCtor(NativeWorker, 'Worker'),
        writable: false,
        configurable: false,
      });
    } catch {}
  }

  if (typeof NativeSharedWorker === 'function') {
    try {
      defineProp(window, 'SharedWorker', {
        value: createGuardedWorkerCtor(NativeSharedWorker, 'SharedWorker'),
        writable: false,
        configurable: false,
      });
    } catch {}
  }

  // 5. Cross-origin WebSocket & RTCPeerConnection guards under tainted state
  if (typeof NativeWebSocket === 'function') {
    const GuardedWebSocket = function(url, protocols) {
      const targetOrigin = normalizeHttpLikeOrigin(url);
      if (isSessionTainted() && !isOriginPinnedOrSame(targetOrigin)) {
        emitTelemetry('WEBSOCKET_BLOCKED', { targetOrigin: targetOrigin });
        throw new NativeDOMException('CAPDOM_POLICY_DENIED: Cross-origin WebSocket blocked in tainted state', 'SecurityError');
      }
      if (arguments.length > 1) {
        return new NativeWebSocket(url, protocols);
      }
      return new NativeWebSocket(url);
    };
    GuardedWebSocket.prototype = NativeWebSocket.prototype;
    defineProp(GuardedWebSocket, 'CONNECTING', { value: 0, enumerable: true });
    defineProp(GuardedWebSocket, 'OPEN', { value: 1, enumerable: true });
    defineProp(GuardedWebSocket, 'CLOSING', { value: 2, enumerable: true });
    defineProp(GuardedWebSocket, 'CLOSED', { value: 3, enumerable: true });
    try {
      defineProp(window, 'WebSocket', {
        value: GuardedWebSocket,
        writable: false,
        configurable: false,
      });
    } catch {}
  }

  function createGuardedRtcCtor(NativeCtor) {
    const GuardedRtc = function(configuration) {
      if (isSessionTainted()) {
        emitTelemetry('WEBRTC_BLOCKED', {});
        throw new NativeDOMException('CAPDOM_POLICY_DENIED: RTCPeerConnection blocked in tainted state', 'SecurityError');
      }
      return arguments.length > 0 ? new NativeCtor(configuration) : new NativeCtor();
    };
    GuardedRtc.prototype = NativeCtor.prototype;
    return GuardedRtc;
  }

  if (typeof NativeRTCPeer === 'function') {
    try {
      defineProp(window, 'RTCPeerConnection', {
        value: createGuardedRtcCtor(NativeRTCPeer),
        writable: false,
        configurable: false,
      });
    } catch {}
  }

  if (typeof NativeWebkitRTCPeer === 'function') {
    try {
      defineProp(window, 'webkitRTCPeerConnection', {
        value: createGuardedRtcCtor(NativeWebkitRTCPeer),
        writable: false,
        configurable: false,
      });
    } catch {}
  }

  void nativeDocCreateElement;
  void NativeError;
})(${serializedConfig});`;
}

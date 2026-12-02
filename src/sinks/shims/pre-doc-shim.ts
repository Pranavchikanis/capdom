export interface PreDocShimConfig {
  readonly bindingName: string;
  readonly allowedOrigins: readonly string[];
  readonly initialTainted?: boolean;
  readonly escalateEventName?: string;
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
  });

  return `(function(cfg) {
  'use strict';

  const defineProp = Object.defineProperty;
  const getOwnDesc = Object.getOwnPropertyDescriptor;
  const NativeURL = window.URL;
  const NativeSet = window.Set;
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
  const NativeWebSocket = window.WebSocket;
  const NativeRTCPeer = window.RTCPeerConnection;
  const NativeWebkitRTCPeer = window.webkitRTCPeerConnection;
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

  if (typeof cfg.escalateEventName === 'string' && cfg.escalateEventName.length > 0) {
    nativeAddEventListener.call(window, cfg.escalateEventName, function() {
      monotonicTainted = true;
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
    // Untrusted origins cannot trigger cross-origin submissions even toward allowed origins.
    if (selfOrigin !== 'null' && !allowedSet.has(selfOrigin)) {
      return false;
    }
    return allowedSet.has(targetOrigin);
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

  // 2. Dynamic <link rel="dns-prefetch"|"preconnect"|"prefetch"> guard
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

  function sanitizeSubtreeLinks(node) {
    if (!node || (node.nodeType !== 1 && node.nodeType !== 11)) {
      return false;
    }
    if (node.nodeType === 1 && shouldBlockLinkElement(node)) {
      return true;
    }
    try {
      const links = nativeQueryAll.call(node, 'link');
      for (let i = 0; i < links.length; i++) {
        shouldBlockLinkElement(links[i]);
      }
    } catch {}
    return false;
  }

  function sanitizeHtmlBeforeInsert(html) {
    if (typeof html !== 'string' || !/dns-prefetch|preconnect|prefetch/i.test(html)) {
      return html;
    }
    if (!nativeInnerHtmlDesc || typeof nativeInnerHtmlDesc.set !== 'function' || typeof nativeInnerHtmlDesc.get !== 'function') {
      return html;
    }
    try {
      const tpl = nativeDocCreateElement.call(document, 'template');
      nativeInnerHtmlDesc.set.call(tpl, html);
      sanitizeSubtreeLinks(tpl.content);
      return nativeInnerHtmlDesc.get.call(tpl);
    } catch {
      return html;
    }
  }

  try {
    defineProp(Node.prototype, 'appendChild', {
      value: function(child) {
        if (sanitizeSubtreeLinks(child)) {
          return child;
        }
        return nativeAppendChild.call(this, child);
      },
      writable: false,
      configurable: false,
    });
    defineProp(Node.prototype, 'insertBefore', {
      value: function(newNode, refNode) {
        if (sanitizeSubtreeLinks(newNode)) {
          return newNode;
        }
        return nativeInsertBefore.call(this, newNode, refNode);
      },
      writable: false,
      configurable: false,
    });
    defineProp(Node.prototype, 'replaceChild', {
      value: function(newNode, oldNode) {
        if (sanitizeSubtreeLinks(newNode)) {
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
          if (typeof arg === 'object' && sanitizeSubtreeLinks(arg)) {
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
          if (typeof arg === 'object' && sanitizeSubtreeLinks(arg)) {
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
      },
      writable: false,
      configurable: false,
    });
    defineProp(Element.prototype, 'insertAdjacentHTML', {
      value: function(pos, html) {
        const cleanHtml = sanitizeHtmlBeforeInsert(html);
        nativeInsertAdjHTML.call(this, pos, cleanHtml);
        const root = this.parentElement || this;
        sanitizeSubtreeLinks(root);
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
          sanitizeSubtreeLinks(this);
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
  } catch {}

  if (typeof NativeMutationObserver === 'function') {
    try {
      const obs = new NativeMutationObserver(function(mutations) {
        for (let i = 0; i < mutations.length; i++) {
          const m = mutations[i];
          if (m.type === 'childList') {
            for (let j = 0; j < m.addedNodes.length; j++) {
              sanitizeSubtreeLinks(m.addedNodes[j]);
            }
          } else if (m.type === 'attributes') {
            shouldBlockLinkElement(m.target);
          }
        }
      });
      obs.observe(document, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['href', 'rel'],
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

  // 4. Cross-origin WebSocket & RTCPeerConnection guards under tainted state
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

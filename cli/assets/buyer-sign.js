/* Touchstone buyer signing — runs entirely in the browser.
 *
 * This file is embedded verbatim into approve.html by `touchstone buyer-page`.
 * It is also loaded by the Node test harness, so every function must work
 * without a DOM.
 *
 * The byte format is not free-form. `touchstone check` verifies Ed25519 over a
 * canonical JSON string that reproduces Go's encoding/json output exactly:
 * compact separators, struct field order, and \u003c/\u003e/\u0026 escaping.
 * Any deviation here produces a signature that looks fine in the browser and
 * fails on the operator's machine, so the encoding lives in one place.
 */
(function (root) {
  'use strict';

  var REQUEST_KIND = 'touchstone-buyer-request-v1';

  var enc = new TextEncoder();

  function hex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return out;
  }

  function fromHex(value) {
    if (typeof value !== 'string' || value.length % 2 !== 0) {
      throw new Error('invalid hex string');
    }
    var out = new Uint8Array(value.length / 2);
    for (var i = 0; i < out.length; i++) {
      var byte = parseInt(value.substr(i * 2, 2), 16);
      if (isNaN(byte)) throw new Error('invalid hex string');
      out[i] = byte;
    }
    return out;
  }

  // JSON.stringify gives the compact form, but it leaves < > & U+2028 U+2029
  // raw. Go escapes those, and the Rust verifier was written against Go.
  var GO_ESCAPES = {
    '<': '\\u003c',
    '>': '\\u003e',
    '&': '\\u0026',
    '\u2028': '\\u2028',
    '\u2029': '\\u2029'
  };

  function q(value) {
    return JSON.stringify(String(value)).replace(
      /[<>&\u2028\u2029]/g,
      function (ch) { return GO_ESCAPES[ch]; }
    );
  }

  function sha256Hex(text) {
    return crypto.subtle
      .digest('SHA-256', enc.encode(text))
      .then(function (buf) { return hex(new Uint8Array(buf)); });
  }

  // Field order must match BuyerRequestPayload in model.rs.
  function requestPayloadJson(p) {
    var f = p.files;
    return '{"kind":' + q(p.kind) +
      ',"slug":' + q(p.slug) +
      ',"version":' + q(p.version) +
      ',"scope_hash":' + q(p.scope_hash) +
      ',"operator_key_id":' + q(p.operator_key_id) +
      ',"operator_public":' + q(p.operator_public) +
      ',"files":{"brief_md":' + q(f.brief_md) +
      ',"acceptance_yaml":' + q(f.acceptance_yaml) +
      ',"forbidden_paths":' + q(f.forbidden_paths) +
      ',"sha256sums":' + q(f.sha256sums) + '}}';
  }

  // Field order must match ApprovalPayload in model.rs.
  function approvalPayloadJson(a) {
    return '{"slug":' + q(a.slug) +
      ',"version":' + q(a.version) +
      ',"hash":' + q(a.hash) +
      ',"role":"buyer"' +
      ',"name":' + q(a.name) +
      ',"at":' + q(a.at) +
      ',"approved":true' +
      ',"key_id":' + q(a.key_id) + '}';
  }

  function publicKeyId(publicHex) {
    return publicHex.slice(0, 16);
  }

  function importOperatorKey(publicHex) {
    return crypto.subtle.importKey(
      'raw', fromHex(publicHex), { name: 'Ed25519' }, false, ['verify']
    );
  }

  /**
   * Re-derive everything the operator claimed, locally. Returns the list of
   * problems found; an empty list means the packet is internally consistent
   * and signed by the key it names.
   */
  // The Rust struct flattens its payload, so the packet on disk has the fields
  // at the top level. Accept a nested shape too, so the same code works if the
  // format ever grows a wrapper.
  function payloadOf(request) {
    if (!request) return null;
    return request.payload || request;
  }

  function verifyRequest(request) {
    var p = payloadOf(request);
    var problems = [];
    if (!p) return Promise.resolve(['request has no payload']);
    if (!request.signature) return Promise.resolve(['request is not signed']);
    if (p.kind !== REQUEST_KIND) problems.push('unknown request kind: ' + p.kind);
    if (!p.files) return Promise.resolve(problems.concat('request has no files'));

    var derivedId = publicKeyId(p.operator_public || '');
    if (derivedId !== p.operator_key_id) {
      problems.push('operator key id does not match its public key');
    }

    // Every embedded file must hash to the value recorded for it.
    var checks = [
      ['brief.md', p.files.brief_md],
      ['acceptance.yaml', p.files.acceptance_yaml],
      ['forbidden.paths', p.files.forbidden_paths]
    ].map(function (row) {
      return sha256Hex(row[1]).then(function (digest) {
        return { name: row[0], digest: digest };
      });
    });

    return Promise.all(checks)
      .then(function (rows) {
        var expected = p.files.sha256sums;
        var rebuilt = '';
        rows
          .slice()
          .sort(function (a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; })
          .forEach(function (row) {
            rebuilt += row.digest + '  ' + row.name + '\n';
          });
        if (rebuilt !== expected) {
          problems.push('file contents do not match the recorded SHA256SUMS');
        }
        return sha256Hex(rebuilt);
      })
      .then(function (root) {
        if (root !== p.scope_hash) {
          problems.push('scope hash ' + p.scope_hash + ' does not match the files (' + root + ')');
        }
        return importOperatorKey(p.operator_public);
      })
      .then(function (key) {
        return crypto.subtle.verify(
          { name: 'Ed25519' }, key, fromHex(request.signature), enc.encode(requestPayloadJson(p))
        );
      })
      .then(function (ok) {
        if (!ok) problems.push('the operator signature does not verify');
        return problems;
      })
      .catch(function (err) {
        problems.push('verification failed: ' + (err && err.message ? err.message : err));
        return problems;
      });
  }

  function generateBuyerKey() {
    return crypto.subtle
      .generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
      .then(function (pair) {
        return crypto.subtle.exportKey('raw', pair.publicKey).then(function (raw) {
          var publicHex = hex(new Uint8Array(raw));
          return crypto.subtle.exportKey('jwk', pair.privateKey).then(function (jwk) {
            return {
              privateKey: pair.privateKey,
              publicHex: publicHex,
              keyId: publicKeyId(publicHex),
              jwk: jwk
            };
          });
        });
      });
  }

  function loadBuyerKey(jwk) {
    return crypto.subtle
      .importKey('jwk', jwk, { name: 'Ed25519' }, true, ['sign'])
      .then(function (privateKey) {
        // A JWK private key carries x; derive the public half from it.
        return crypto.subtle
          .exportKey('jwk', privateKey)
          .then(function (exported) {
            var publicHex = hex(fromHex(b64urlToHex(exported.x)));
            return {
              privateKey: privateKey,
              publicHex: publicHex,
              keyId: publicKeyId(publicHex),
              jwk: exported
            };
          });
      });
  }

  function b64urlToHex(value) {
    var b64 = value.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    var raw = atob(b64);
    var out = '';
    for (var i = 0; i < raw.length; i++) {
      out += (raw.charCodeAt(i) < 16 ? '0' : '') + raw.charCodeAt(i).toString(16);
    }
    return out;
  }

  function signApproval(request, buyer, name, at) {
    var p = payloadOf(request);
    var body = {
      slug: p.slug,
      version: p.version,
      hash: p.scope_hash,
      role: 'buyer',
      name: name,
      at: at,
      approved: true,
      key_id: buyer.keyId
    };
    return crypto.subtle
      .sign({ name: 'Ed25519' }, buyer.privateKey, enc.encode(approvalPayloadJson(body)))
      .then(function (sig) {
        body.signature = hex(new Uint8Array(sig));
        return body;
      });
  }

  // Pretty-printed for humans; the signature covers the compact payload above.
  function approvalFileText(approval) {
    var lines = [
      '{',
      '  "slug": ' + q(approval.slug) + ',',
      '  "version": ' + q(approval.version) + ',',
      '  "hash": ' + q(approval.hash) + ',',
      '  "role": ' + q(approval.role) + ',',
      '  "name": ' + q(approval.name) + ',',
      '  "at": ' + q(approval.at) + ',',
      '  "approved": true,',
      '  "key_id": ' + q(approval.key_id) + ',',
      '  "signature": ' + q(approval.signature),
      '}'
    ];
    return lines.join('\n') + '\n';
  }

  function publicKeyFileText(buyer) {
    var lines = [
      '{',
      '  "algorithm": "ed25519",',
      '  "key_id": ' + q(buyer.keyId) + ',',
      '  "public": ' + q(buyer.publicHex),
      '}'
    ];
    return lines.join('\n') + '\n';
  }

  function rfc3339Now() {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  }

  var api = {
    REQUEST_KIND: REQUEST_KIND,
    verifyRequest: verifyRequest,
    generateBuyerKey: generateBuyerKey,
    loadBuyerKey: loadBuyerKey,
    signApproval: signApproval,
    approvalFileText: approvalFileText,
    publicKeyFileText: publicKeyFileText,
    payloadOf: payloadOf,
    requestPayloadJson: requestPayloadJson,
    approvalPayloadJson: approvalPayloadJson,
    sha256Hex: sha256Hex,
    rfc3339Now: rfc3339Now
  };

  root.TouchstoneBuyer = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);

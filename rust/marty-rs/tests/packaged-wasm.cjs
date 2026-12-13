const assert = require('node:assert/strict');
const { test } = require('node:test');

const bindings = require('../pkg');

test('Open Badges exports the supported version only', () => {
  assert.equal(typeof bindings.open_badge_ob3_verify, 'function');
  assert.equal(Object.hasOwn(bindings, 'open_badge_ob2_verify'), false);
});

test('pre-authorized offers preserve the WASM wire contract', () => {
  const issuer = 'https://issuer.example/base';
  const configurations = ['EmployeeCard', 'StudentCard'];

  for (const pinRequired of [false, true]) {
    for (const code of ['', 'code with "quotes" and a newline\n']) {
      const offer = bindings.create_credential_offer(
        issuer, JSON.stringify(configurations), code, pinRequired,
      );
      assert.deepEqual(JSON.parse(offer), {
        credential_issuer: issuer,
        credential_configuration_ids: configurations,
        grants: {
          'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
            'pre-authorized_code': code,
            user_pin_required: pinRequired,
          },
        },
      });
    }
  }
});

test('authorization-code offers generate fresh UUIDs and ignore the PIN flag', () => {
  const issuer = 'https://issuer.example';
  const states = [false, true].map((pinRequired) => {
    const offer = JSON.parse(
      bindings.create_credential_offer(issuer, '[]', undefined, pinRequired),
    );
    const state = offer.grants.authorization_code.issuer_state;
    assert.match(state, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
    assert.deepEqual(offer, {
      credential_issuer: issuer,
      credential_configuration_ids: [],
      grants: { authorization_code: { issuer_state: state } },
    });
    return state;
  });

  assert.notEqual(states[0], states[1]);
});

test('invalid credential types retain the exported error boundary', () => {
  for (const input of ['not json', '{}', 'null', '[7]']) {
    assert.throws(
      () => bindings.create_credential_offer('https://issuer.example', input, 'code', false),
      (error) => typeof error === 'string' && error.startsWith('Invalid credential types JSON:'),
    );
  }
});

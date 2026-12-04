// SPDX-FileCopyrightText: 2026 XWiki CryptPad Team <contact@cryptpad.org> and contributors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

/* global process */
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const Nacl = require('tweetnacl/nacl-fast');
const Crypto = require('chainpad-crypto');

// The worker modules share these objects: replacing their methods lets the
// team module run without any network access.
const Crypt = require('../../../src/common/cryptget');
const Roster = require('../../../src/worker/components/roster');
const Team = require('../../../src/worker/modules/team');

const b64 = function (u8) { return Buffer.from(u8).toString('base64'); };

const originalGet = Crypt.get;
const originalCreate = Roster.create;
const originalConsoleError = console.error;

test.after(function () {
    Crypt.get = originalGet;
    Roster.create = originalCreate;
    console.error = originalConsoleError;
    // the team module may leave timers behind
    setTimeout(function () { process.exit(process.exitCode || 0); }, 50).unref();
});

// Build a minimal environment for ACCEPT_LINK_INVITATION.
// opts.alreadyInvited: our own curvePublic is already in the team roster
// opts.alreadyMember: the team is already in our team list
const setup = function (opts) {
    const me = Nacl.box.keyPair();
    const ephemeral = Nacl.box.keyPair();
    const myCurve = b64(me.publicKey);
    const ephemeralCurve = b64(ephemeral.publicKey);
    const teamChannel = 'a'.repeat(32);

    const inviteContent = {
        teamData: {
            channel: teamChannel,
            keys: {
                roster: {
                    channel: 'b'.repeat(32),
                    edit: Crypto.Team.createSeed()
                }
            }
        },
        ephemeral: {
            curvePublic: ephemeralCurve,
            curvePrivate: b64(ephemeral.secretKey)
        }
    };

    const members = {};
    members[ephemeralCurve] = { role: 'VIEWER', displayName: '', pending: true };
    if (opts.alreadyInvited) {
        members[myCurve] = { role: 'VIEWER', displayName: '', pending: true };
    }

    const calls = { create: 0, accept: [] };

    Crypt.get = function (secrets, cb) {
        cb(null, JSON.stringify(inviteContent));
    };
    Roster.create = function (cfg, cb) {
        calls.create++;
        cb(null, {
            getState: function () { return { members: members }; },
            accept: function (curve, cb) {
                calls.accept.push(curve);
                try {
                    // the real roster command decides whether it is valid
                    Roster.commands.ACCEPT(curve, ephemeralCurve, {
                        internal: { initialized: true },
                        state: { members: members }
                    });
                } catch (e) {
                    return void cb(e.message);
                }
                // stop here: joining the team is not part of this test
                cb('STOP_BEFORE_JOIN');
            },
            stop: function () {}
        });
    };

    const store = {
        loggedIn: true,
        offline: false,
        network: {},
        proxy: {
            edPublic: b64(Nacl.sign.keyPair().publicKey),
            curvePublic: myCurve,
            teams: {},
            on: function () {}
        }
    };
    const team = Team.init({ store: store }, function () { return function () {}; }, function () {});
    if (opts.alreadyMember) {
        store.proxy.teams.myTeam = { channel: teamChannel };
    }

    return {
        calls: calls,
        myCurve: myCurve,
        accept: function () {
            console.error = function () {};
            return new Promise(function (resolve) {
                team.execCommand('client', {
                    cmd: 'ACCEPT_LINK_INVITATION',
                    data: { bytes64: b64(Nacl.randomBytes(64)) }
                }, resolve);
            }).then(function (res) {
                console.error = originalConsoleError;
                return res;
            });
        }
    };
};

test('already invited: reports ALREADY_INVITED without accepting', { timeout: 10000 }, async function () {
    const env = setup({ alreadyInvited: true });
    const res = await env.accept();
    assert.deepStrictEqual(res, { error: 'ALREADY_INVITED' });
    assert.strictEqual(env.calls.accept.length, 0);
});

test('already a member: reports ALREADY_MEMBER', { timeout: 10000 }, async function () {
    const env = setup({ alreadyMember: true });
    const res = await env.accept();
    assert.deepStrictEqual(res, { error: 'ALREADY_MEMBER' });
    assert.strictEqual(env.calls.create, 0);
});

test('ordinary user: accepts with their own curvePublic', { timeout: 10000 }, async function () {
    const env = setup({});
    await env.accept();
    assert.deepStrictEqual(env.calls.accept, [env.myCurve]);
});

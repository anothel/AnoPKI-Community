# SPDX-License-Identifier: MPL-2.0
"""Local ACME protocol probe for a newly created Certbot test lineage."""
import base64
import http.client
import importlib.metadata
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from verify_multisan import require
from verify_renewal import NAME, verify_orders


def order_state(db, original):
    rows = db.execute("""
        SELECT o.id, o.account_id, o.status, o.requested_dns_names, o.certificate_id,
               a.id, a.status, c.id, c.token, c.status, c.validated_at
        FROM acme_orders o JOIN acme_authorizations a ON a.order_id=o.id
        JOIN acme_challenges c ON c.authorization_id=a.id
        WHERE a.identifier_type='dns' AND a.identifier_value=? AND c.type='http-01'
    """, (NAME,)).fetchall()
    require(len(rows) == 2)
    old, new = sorted(rows, key=lambda r: r[0] != original)
    require(old[0] == original and old[1] == new[1] and old[1])
    require(all(json.loads(r[3]) == [NAME] for r in rows))
    require(old[2] == old[6] == old[9] == 'valid' and old[10])
    require(new[2] == new[6] == new[9] == 'pending' and not new[4] and not new[10])
    require(all(old[i] and new[i] and old[i] != new[i] for i in (0, 5, 7, 8)))
    require(db.execute('SELECT id FROM certificates').fetchall() == [(old[4],)])
    return old, new


def verify_rejection(response):
    require(response.status_code == 409)
    require(response.headers['Content-Type'].split(';')[0] == 'application/problem+json')
    problem = response.json()
    require(problem['type'] == 'urn:ietf:params:acme:error:malformed' and problem['status'] == 409)


def verify_ack(response):
    # An empty JWS payload is POST-as-GET. The challenge ACK must encode {}.
    payload = json.loads(response.request.body)['payload']
    require(payload == 'e30')


def verify_single_issue(base):
    # Read only this fixture's counters, without a proxy or redirects.
    require(re.fullmatch(r'http://127\.0\.0\.1:[0-9]+', base))
    conn = http.client.HTTPConnection('127.0.0.1', int(base.rsplit(':', 1)[1]), timeout=10)
    try:
        conn.request('GET', '/debug/vars')
        response = conn.getresponse()
        require(response.status == 200)
        counts = json.load(response)['anopki_operations_total']
        success = counts.get('signer:issue:success')
        errors = counts.get('signer:issue:error', 0)
        require(type(success) is int and success == 1)
        require(type(errors) is int and errors == 0)
    finally:
        conn.close()


def probe(root, base, stage):
    import josepy as jose
    from acme import client, errors, messages

    require(importlib.metadata.version('acme') == '5.6.0')
    require(re.fullmatch(r'http://127\.0\.0\.1:[0-9]+', base))
    require(root.parent == Path('.tmp').resolve() and root.name.startswith('acme-renewal.'))
    keyfile, = (root/'config/accounts').rglob('private_key.json')
    account = messages.RegistrationResource.json_loads((keyfile.parent/'regr.json').read_text())
    key = jose.JWK.json_loads(keyfile.read_text())
    network = client.ClientNetwork(key, account=account)
    network.session.trust_env = False
    received = []
    network.session.hooks['response'].append(lambda response, **kw: received.append(response))

    class Order(jose.JSONObjectWithFields):
        identifiers: list = jose.field('identifiers')

    class Finalize(jose.JSONObjectWithFields):
        csr: str = jose.field('csr')

    class ChallengeAck(jose.JSONObjectWithFields):
        def __bool__(self):
            # ClientNetwork sends an empty payload for false-valued objects.
            return True

    def post(path, obj):
        return network.post(base + path, obj, new_nonce_url=base + '/acme/new-nonce',
                            allow_redirects=False, timeout=15)

    def rejected(path, obj):
        received.clear()
        try:
            post(path, obj)
        except errors.ConflictError:
            # ClientNetwork maps every 409 to ConflictError regardless of the problem type.
            verify_rejection(received[-1])
        else:
            raise ValueError('expected an ACME conflict')

    with sqlite3.connect((root/'anopki.db').as_uri() + '?mode=ro', uri=True) as db:
        first = verify_orders(db, 1)
        original, = first
        account_id, = db.execute('SELECT id FROM acme_accounts').fetchone()
        require(account.uri == base + '/acme/account/' + account_id)
        verify_single_issue(base)
        stage[0] = 21
        response = post('/acme/new-order', Order(identifiers=[{'type': 'dns', 'value': NAME}]))
        require(response.status_code == 201)
        old, new = order_state(db, original)
        order = response.json()
        require(order['authorizations'] == [base + '/acme/authz/' + new[5]])
        finalize = '/acme/order/' + new[0] + '/finalize'
        require(order['finalize'] == base + finalize)
        csr = subprocess.check_output([
            'openssl', 'req', '-new', '-key', str(root/'config/live'/NAME/'privkey.pem'),
            '-subj', '/CN=' + NAME, '-addext', 'subjectAltName=DNS:' + NAME, '-outform', 'DER'
        ], timeout=15)
        stage[0] = 22
        rejected('/acme/challenge/' + old[7], ChallengeAck())
        verify_ack(received[-1])
        require(order_state(db, original) == (old, new))
        verify_single_issue(base)
        stage[0] = 23
        rejected(finalize, Finalize(csr=base64.urlsafe_b64encode(csr).decode().rstrip('=')))
        stage[0] = 24
        require(order_state(db, original) == (old, new))
        verify_single_issue(base)
        require(verify_counts(db))
        require(db.execute('SELECT id, status FROM acme_accounts').fetchall() == [(account_id, 'valid')])
        require(db.execute('SELECT id, certificate_pem FROM certificates').fetchall() == [first[original]])


def verify_counts(db):
    return all(db.execute('SELECT count(*) FROM ' + table).fetchone() == (2,)
               for table in ('acme_orders', 'acme_authorizations', 'acme_challenges'))


if __name__ == '__main__':
    os.umask(0o077)
    stage = [20]
    try:
        probe(Path(sys.argv[1]).resolve(), sys.argv[2], stage)
    except Exception:
        sys.exit(stage[0])

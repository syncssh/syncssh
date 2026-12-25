"""Tests for PATCH /api/v1/public-keys/<id>/ (server assignment of a key)."""
import json

from django.contrib.auth import get_user_model
from django.test import TestCase

from core.models import PublicKey, Server
from organizations.models import Organization, OrganizationMembership, Role

User = get_user_model()


class PublicKeyServerAssignmentTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org", slug="org")
        self.other_org = Organization.objects.create(name="Other", slug="other")
        self.owner = User.objects.create_user(username="owner", password="pw", email="o@example.com")
        OrganizationMembership.objects.create(user=self.owner, organization=self.org, role=Role.OWNER)

        self.web = self._server(self.org, "web")
        self.db = self._server(self.org, "db")
        self.foreign_server = self._server(self.other_org, "foreign")

        self.key = self._key(self.org)
        self.key.servers.set([self.web, self.db])
        self.client.force_login(self.owner)

    def _server(self, org, name):
        raw = Server.generate_token()
        return Server.objects.create(
            organization=org,
            name=name,
            ip_address="10.0.0.1",
            ssh_user="root",
            token_hash=Server.hash_token(raw),
            token_prefix=raw[:12],
            is_active=True,
        )

    def _key(self, org):
        return PublicKey.objects.create(
            user=self.owner,
            organization=org,
            key_title="laptop",
            key_payload="ssh-ed25519 AAAA tester",
            deploy_to_all=False,
        )

    def _patch(self, key, **data):
        return self.client.patch(
            f"/api/v1/public-keys/{key.id}/",
            data=json.dumps(data),
            content_type="application/json",
        )

    def test_empty_list_clears_all_assignments(self):
        resp = self._patch(self.key, server_ids=[], deploy_to_all=False)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["assigned_servers"], [])
        self.assertFalse(self.key.servers.exists())

    def test_omitted_server_ids_preserves_assignments(self):
        resp = self._patch(self.key, deploy_to_all=False)
        self.assertEqual(resp.status_code, 200)
        self.assertCountEqual(self.key.servers.all(), [self.web, self.db])

    def test_non_empty_list_replaces_assignments(self):
        resp = self._patch(self.key, server_ids=[self.db.id], deploy_to_all=False)
        self.assertEqual(resp.status_code, 200)
        self.assertCountEqual(self.key.servers.all(), [self.db])

    def test_servers_of_other_organizations_are_not_assigned(self):
        resp = self._patch(
            self.key, server_ids=[self.web.id, self.foreign_server.id], deploy_to_all=False
        )
        self.assertEqual(resp.status_code, 200)
        self.assertCountEqual(self.key.servers.all(), [self.web])

    def test_keys_of_other_organizations_cannot_be_changed(self):
        foreign_key = self._key(self.other_org)
        foreign_key.servers.set([self.foreign_server])
        resp = self._patch(foreign_key, server_ids=[], deploy_to_all=False)
        self.assertEqual(resp.status_code, 404)
        self.assertCountEqual(foreign_key.servers.all(), [self.foreign_server])

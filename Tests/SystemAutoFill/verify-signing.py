"""Reject a signed bundle that could access the production app's storage."""

import plistlib
import sys
from pathlib import Path


def verify(info, entitlements, expected_bundle, lab_bundle, role):
    def require(condition, message):
        if not condition:
            raise ValueError(message)

    require(lab_bundle == 'dev.moooyo.openvault.autofill-lab', 'Unexpected lab identity.')
    suffix = {'app': '', 'extension': '.autofill', 'runner': '.uitests.xctrunner'}[role]
    require(expected_bundle == lab_bundle + suffix, 'Unexpected identity for the requested role.')
    require(info.get('CFBundleIdentifier') == expected_bundle, 'The signed bundle has an unexpected identifier.')
    team = entitlements.get('com.apple.developer.team-identifier')
    application_id = entitlements.get('application-identifier', '')
    require(bool(team) and application_id == f'{team}.{expected_bundle}', 'Unexpected signed application identifier.')
    require(entitlements.get('get-task-allow') is True, 'A development-signed build is required.')
    groups = entitlements.get('com.apple.security.application-groups', [])
    keychain = entitlements.get('keychain-access-groups', [])
    provider = entitlements.get('com.apple.developer.authentication-services.autofill-credential-provider', False)
    if role == 'runner':
        require(not groups, 'The test runner must not have shared app groups.')
        require(all(group == application_id for group in keychain), 'The runner must not share a keychain group.')
        require(not provider, 'The test runner must not provide AutoFill credentials.')
        return

    shared_group = f'group.{lab_bundle}'
    shared_keychain = f'{team}.{lab_bundle}.shared'
    require(groups == [shared_group], 'Expected only the isolated lab App Group.')
    require(shared_keychain in keychain and all(group in (application_id, shared_keychain) for group in keychain),
            'Expected the isolated lab keychain and no unrelated access groups.')
    require(info.get('OpenVaultAppGroupID') == shared_group and info.get('OpenVaultKeychainAccessGroup') == shared_keychain
            and info.get('OpenVaultKeychainService') == lab_bundle, 'The bundle does not select the isolated storage settings.')
    require(info.get('CFBundleDisplayName') == 'OpenVault AutoFill Lab', 'The lab display name must be distinct from production.')
    if role == 'extension':
        require(provider is True, 'The lab extension is missing the system AutoFill entitlement.')


if __name__ == '__main__':
    info_path, entitlements_path, bundle_id, lab_id, signing_role = sys.argv[1:]
    try:
        verify(plistlib.loads(Path(info_path).read_bytes()), plistlib.loads(Path(entitlements_path).read_bytes()),
               bundle_id, lab_id, signing_role)
    except (ValueError, KeyError) as error:
        raise SystemExit(f'Lab signing verification failed: {error}') from None
    print(f'Isolated development signing verified ({signing_role}).')

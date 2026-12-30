import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from actions_traps import RULES, main, scan_file, scan_text  # noqa: E402
from actions_traps.cli import SEVERITIES  # noqa: E402

SHA = "a" * 40


def codes(source, filename="<stdin>"):
    return [f.code for f in scan_text(source, filename=filename)]


def wf(steps, on="push", top="", job=""):
    """A clean-by-default workflow around the given steps."""
    return ("name: CI\n"
            "on: %s\n"
            "permissions:\n"
            "  contents: read\n"
            "%s"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-24.04\n"
            "    timeout-minutes: 10\n"
            "%s"
            "    steps:\n"
            "%s" % (on, top, job, steps))


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


CLEAN = wf("      - uses: actions/checkout@%s\n"
           "        with:\n"
           "          persist-credentials: false\n"
           "      - run: make test\n" % SHA)



class Structure(unittest.TestCase):
    def test_missing_jobs(self):
        src = 'name: CI\non: push\n'
        self.assertIn("GA001", codes(src))

    def test_missing_on(self):
        src = 'name: CI\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA001", codes(src))

    def test_tab_indentation(self):
        src = 'name: CI\non: push\njobs:\n\tbuild:\n    runs-on: ubuntu-24.04\n'
        self.assertIn("GA001", codes(src))

    def test_garbage_text(self):
        src = 'hello world\nthis is not yaml at all\n'
        self.assertIn("GA001", codes(src))

    def test_clean_workflow(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='')
        self.assertNotIn("GA001", codes(src))



class DangerousTriggerCheckout(unittest.TestCase):
    def test_pr_target_head_sha(self):
        src = wf('      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n', on='pull_request_target', top='', job='')
        self.assertIn("GA002", codes(src))

    def test_workflow_run_head(self):
        src = wf('      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.workflow_run.head_branch }}\n', on='workflow_run', top='', job='')
        self.assertIn("GA002", codes(src))

    def test_gh_pr_checkout_issue_comment(self):
        src = wf('      - run: gh pr checkout 12\n', on='issue_comment', top='', job='')
        self.assertIn("GA002", codes(src))

    def test_pr_target_base_ref_ok(self):
        src = wf('      - uses: actions/checkout@v4\n        with:\n          ref: main\n', on='pull_request_target', top='', job='')
        self.assertNotIn("GA002", codes(src))

    def test_pull_request_head_ok(self):
        src = wf('      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n', on='pull_request', top='', job='')
        self.assertNotIn("GA002", codes(src))



class ScriptInjection(unittest.TestCase):
    def test_issue_title(self):
        src = wf('      - run: echo "${{ github.event.issue.title }}"\n', on='issues', top='', job='')
        self.assertIn("GA003", codes(src))

    def test_dispatch_input(self):
        src = wf('      - run: deploy ${{ inputs.tag }}\n', on='workflow_dispatch', top='', job='')
        self.assertIn("GA003", codes(src))

    def test_head_ref(self):
        src = wf('      - run: echo ${{ github.head_ref }}\n', on='pull_request', top='', job='')
        self.assertIn("GA003", codes(src))

    def test_env_mitigation_ok(self):
        src = wf('      - run: echo "$TITLE"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n', on='issues', top='', job='')
        self.assertNotIn("GA003", codes(src))

    def test_github_sha_ok(self):
        src = wf('      - run: echo ${{ github.sha }}\n', on='push', top='', job='')
        self.assertNotIn("GA003", codes(src))



class ActionBranchRef(unittest.TestCase):
    def test_main(self):
        src = wf('      - uses: actions/checkout@main\n', on='push', top='', job='')
        self.assertIn("GA004", codes(src))

    def test_master(self):
        src = wf('      - uses: some/action@master\n', on='push', top='', job='')
        self.assertIn("GA004", codes(src))

    def test_no_ref(self):
        src = wf('      - uses: some/action\n', on='push', top='', job='')
        self.assertIn("GA004", codes(src))

    def test_sha_ok(self):
        src = wf('      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n', on='push', top='', job='')
        self.assertNotIn("GA004", codes(src))

    def test_local_ok(self):
        src = wf('      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n      - uses: ./local\n', on='push', top='', job='')
        self.assertNotIn("GA004", codes(src))



class UnpinnedActionRef(unittest.TestCase):
    def test_tag(self):
        src = wf('      - uses: actions/checkout@v4\n', on='push', top='', job='')
        self.assertIn("GA005", codes(src))

    def test_official_tag_is_info_third_party_warning(self):
        official = scan_text(wf("      - uses: actions/checkout@v4\n"))
        third = scan_text(wf("      - uses: vendor/action@v1\n"))
        self.assertEqual(
            [f.severity for f in official if f.code == "GA005"],
            ["info"])
        self.assertEqual(
            [f.severity for f in third if f.code == "GA005"],
            ["warning"])

    def test_short_sha(self):
        src = wf('      - uses: actions/checkout@11bd719\n', on='push', top='', job='')
        self.assertIn("GA005", codes(src))

    def test_full_sha_ok(self):
        src = wf('      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n', on='push', top='', job='')
        self.assertNotIn("GA005", codes(src))

    def test_branch_is_ga004_not_ga005(self):
        src = wf('      - uses: actions/checkout@main\n', on='push', top='', job='')
        self.assertNotIn("GA005", codes(src))



class PermissionsWriteAll(unittest.TestCase):
    def test_top_level(self):
        src = 'name: CI\non: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA006", codes(src))

    def test_job_level(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='    permissions: write-all\n')
        self.assertIn("GA006", codes(src))

    def test_read_all_ok(self):
        src = 'name: CI\non: push\npermissions: read-all\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertNotIn("GA006", codes(src))



class MissingPermissions(unittest.TestCase):
    def test_no_permissions(self):
        src = 'name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA007", codes(src))

    def test_top_level_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='')
        self.assertNotIn("GA007", codes(src))

    def test_every_job_sets_ok(self):
        src = 'name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions:\n      contents: read\n    steps:\n      - run: echo hi\n'
        self.assertNotIn("GA007", codes(src))

    def test_one_job_missing(self):
        src = 'name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions:\n      contents: read\n    steps:\n      - run: echo hi\n  test:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA007", codes(src))



class SecretEchoed(unittest.TestCase):
    def test_echo_secret(self):
        src = wf('      - run: echo "${{ secrets.TOKEN }}"\n', on='push', top='', job='')
        self.assertIn("GA008", codes(src))

    def test_echo_github_token_var(self):
        src = wf('      - run: echo "$GITHUB_TOKEN"\n', on='push', top='', job='')
        self.assertIn("GA008", codes(src))

    def test_printenv_with_secrets(self):
        src = wf('      - run: |\n          printenv\n        env:\n          TOKEN: ${{ secrets.TOKEN }}\n', on='push', top='', job='')
        self.assertIn("GA008", codes(src))

    def test_echo_plain_ok(self):
        src = wf('      - run: echo hello\n', on='push', top='', job='')
        self.assertNotIn("GA008", codes(src))

    def test_test_nonempty_ok(self):
        src = wf('      - run: test -n "${{ secrets.TOKEN }}"\n', on='push', top='', job='')
        self.assertNotIn("GA008", codes(src))



class XtraceWithSecrets(unittest.TestCase):
    def test_set_x(self):
        src = wf('      - run: |\n          set -x\n          deploy\n        env:\n          TOKEN: ${{ secrets.TOKEN }}\n', on='push', top='', job='')
        self.assertIn("GA009", codes(src))

    def test_bash_x(self):
        src = wf('      - run: bash -x deploy.sh\n        env:\n          TOKEN: ${{ secrets.TOKEN }}\n', on='push', top='', job='')
        self.assertIn("GA009", codes(src))

    def test_no_secrets_ok(self):
        src = wf('      - run: |\n          set -x\n          make test\n', on='push', top='', job='')
        self.assertNotIn("GA009", codes(src))



class ContinueOnError(unittest.TestCase):
    def test_step(self):
        src = wf('      - run: make test\n        continue-on-error: true\n', on='push', top='', job='')
        self.assertIn("GA010", codes(src))

    def test_job(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='    continue-on-error: true\n')
        self.assertIn("GA010", codes(src))

    def test_false_ok(self):
        src = wf('      - run: make test\n        continue-on-error: false\n', on='push', top='', job='')
        self.assertNotIn("GA010", codes(src))

    def test_expression_ok(self):
        src = wf('      - run: make test\n        continue-on-error: ${{ matrix.experimental }}\n', on='push', top='', job='')
        self.assertNotIn("GA010", codes(src))



class CachePrivileged(unittest.TestCase):
    def test_pr_target(self):
        src = wf("      - uses: actions/cache@v4\n        with:\n          path: ~/.cache\n          key: ${{ hashFiles('lock') }}\n", on='pull_request_target', top='', job='')
        self.assertIn("GA011", codes(src))

    def test_cache_restore_workflow_run(self):
        src = wf("      - uses: actions/cache/restore@v4\n        with:\n          path: ~/.cache\n          key: ${{ hashFiles('lock') }}\n", on='workflow_run', top='', job='')
        self.assertIn("GA011", codes(src))

    def test_push_ok(self):
        src = wf("      - uses: actions/cache@v4\n        with:\n          path: ~/.cache\n          key: ${{ hashFiles('lock') }}\n", on='push', top='', job='')
        self.assertNotIn("GA011", codes(src))



class SelfHostedFork(unittest.TestCase):
    def test_pull_request(self):
        src = 'name: CI\non: pull_request\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: [self-hosted, linux]\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA012", codes(src))

    def test_push_ok(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: [self-hosted, linux]\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertNotIn("GA012", codes(src))

    def test_hosted_pr_ok(self):
        src = wf('      - run: echo hi\n', on='pull_request', top='', job='')
        self.assertNotIn("GA012", codes(src))



class CurlPipeShell(unittest.TestCase):
    def test_curl_bash(self):
        src = wf('      - run: curl -fsSL https://example.com/i.sh | bash\n', on='push', top='', job='')
        self.assertIn("GA013", codes(src))

    def test_wget_sh(self):
        src = wf('      - run: wget -qO- https://example.com/i.sh | sh\n', on='push', top='', job='')
        self.assertIn("GA013", codes(src))

    def test_bash_process_sub(self):
        src = wf('      - run: bash <(curl -s https://example.com/i.sh)\n', on='push', top='', job='')
        self.assertIn("GA013", codes(src))

    def test_download_to_file_ok(self):
        src = wf('      - run: curl -o tool.tar.gz https://example.com/tool.tar.gz && sha256sum -c sums.txt\n', on='push', top='', job='')
        self.assertNotIn("GA013", codes(src))



class DownloadChecksum(unittest.TestCase):
    def test_curl_lo(self):
        src = wf('      - run: curl -LO https://example.com/tool-1.0.tar.gz\n', on='push', top='', job='')
        self.assertIn("GA014", codes(src))

    def test_wget_o(self):
        src = wf('      - run: wget -O tool https://example.com/tool\n', on='push', top='', job='')
        self.assertIn("GA014", codes(src))

    def test_with_checksum_ok(self):
        src = wf('      - run: |\n          curl -LO https://example.com/tool.tar.gz\n          echo "abc  tool.tar.gz" | sha256sum -c -\n', on='push', top='', job='')
        self.assertNotIn("GA014", codes(src))

    def test_localhost_ok(self):
        src = wf('      - run: curl -o out.json http://localhost:8080/health\n', on='push', top='', job='')
        self.assertNotIn("GA014", codes(src))



class MissingTimeout(unittest.TestCase):
    def test_no_timeout(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA015", codes(src))

    def test_timeout_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='')
        self.assertNotIn("GA015", codes(src))

    def test_reusable_ok(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: octo/repo/.github/workflows/reuse.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
        self.assertNotIn("GA015", codes(src))



class FloatingRunner(unittest.TestCase):
    def test_ubuntu_latest(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA016", codes(src))

    def test_windows_latest(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: windows-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA016", codes(src))

    def test_pinned_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='')
        self.assertNotIn("GA016", codes(src))



class ConcurrencyCancel(unittest.TestCase):
    def test_top_no_cancel(self):
        src = wf('      - run: echo hi\n', on='push', top='concurrency: ci\n', job='')
        self.assertIn("GA017", codes(src))

    def test_cancel_false(self):
        src = wf('      - run: echo hi\n', on='push', top='concurrency:\n  group: ci\n  cancel-in-progress: false\n', job='')
        self.assertIn("GA017", codes(src))

    def test_cancel_true_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='concurrency:\n  group: ci\n  cancel-in-progress: true\n', job='')
        self.assertNotIn("GA017", codes(src))



class UndefinedStepOutput(unittest.TestCase):
    def test_undefined(self):
        src = wf('      - run: echo ${{ steps.version.outputs.value }}\n', on='push', top='', job='')
        self.assertIn("GA018", codes(src))

    def test_defined_ok(self):
        src = wf('      - id: version\n        run: echo "value=1" >> $GITHUB_OUTPUT\n      - run: echo ${{ steps.version.outputs.value }}\n', on='push', top='', job='')
        self.assertNotIn("GA018", codes(src))

    def test_conclusion_not_outputs_ok(self):
        src = wf('      - run: echo ${{ steps.version.conclusion }}\n', on='push', top='', job='')
        self.assertNotIn("GA018", codes(src))



class TokenThirdParty(unittest.TestCase):
    def test_secrets_github_token(self):
        src = wf('      - uses: vendor/action@v1\n        with:\n          token: ${{ secrets.GITHUB_TOKEN }}\n', on='push', top='', job='')
        self.assertIn("GA019", codes(src))

    def test_github_token_context(self):
        src = wf('      - uses: vendor/action@v1\n        with:\n          token: ${{ github.token }}\n', on='push', top='', job='')
        self.assertIn("GA019", codes(src))

    def test_official_action_ok(self):
        src = wf('      - uses: actions/labeler@v5\n        with:\n          repo-token: ${{ secrets.GITHUB_TOKEN }}\n', on='push', top='', job='')
        self.assertNotIn("GA019", codes(src))

    def test_other_secret_ok(self):
        src = wf('      - uses: vendor/action@v1\n        with:\n          api-key: ${{ secrets.VENDOR_KEY }}\n', on='push', top='', job='')
        self.assertNotIn("GA019", codes(src))



class PersistCredentials(unittest.TestCase):
    def test_pr_no_persist_setting(self):
        src = wf('      - uses: actions/checkout@v4\n', on='pull_request', top='', job='')
        self.assertIn("GA020", codes(src))

    def test_persist_true(self):
        src = wf('      - uses: actions/checkout@v4\n        with:\n          persist-credentials: true\n', on='pull_request_target', top='', job='')
        self.assertIn("GA020", codes(src))

    def test_persist_false_ok(self):
        src = wf('      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n', on='pull_request', top='', job='')
        self.assertNotIn("GA020", codes(src))

    def test_push_ok(self):
        src = wf('      - uses: actions/checkout@v4\n', on='push', top='', job='')
        self.assertNotIn("GA020", codes(src))



class ArtifactWorkspace(unittest.TestCase):
    def test_path_dot(self):
        src = wf('      - uses: actions/upload-artifact@v4\n        with:\n          path: .\n', on='push', top='', job='')
        self.assertIn("GA021", codes(src))

    def test_path_globstar(self):
        src = wf("      - uses: actions/upload-artifact@v4\n        with:\n          path: '**'\n", on='push', top='', job='')
        self.assertIn("GA021", codes(src))

    def test_path_dist_ok(self):
        src = wf('      - uses: actions/upload-artifact@v4\n        with:\n          path: dist/\n', on='push', top='', job='')
        self.assertNotIn("GA021", codes(src))



class DeprecatedCommand(unittest.TestCase):
    def test_set_output(self):
        src = wf('      - run: echo "::set-output name=v::1"\n', on='push', top='', job='')
        self.assertIn("GA022", codes(src))

    def test_set_env(self):
        src = wf('      - run: echo "::set-env name=V::1"\n', on='push', top='', job='')
        self.assertIn("GA022", codes(src))

    def test_env_file_ok(self):
        src = wf('      - run: echo "v=1" >> $GITHUB_OUTPUT\n', on='push', top='', job='')
        self.assertNotIn("GA022", codes(src))



class DeprecatedAction(unittest.TestCase):
    def test_checkout_v2(self):
        src = wf('      - uses: actions/checkout@v2\n', on='push', top='', job='')
        self.assertIn("GA023", codes(src))

    def test_upload_v3(self):
        src = wf('      - uses: actions/upload-artifact@v3\n        with:\n          path: dist/\n', on='push', top='', job='')
        self.assertIn("GA023", codes(src))

    def test_setup_node_v2(self):
        src = wf('      - uses: actions/setup-node@v2\n', on='push', top='', job='')
        self.assertIn("GA023", codes(src))

    def test_checkout_v4_ok(self):
        src = wf('      - uses: actions/checkout@v4\n', on='push', top='', job='')
        self.assertNotIn("GA023", codes(src))



class QuotedBooleanIf(unittest.TestCase):
    def test_quoted_false_step(self):
        src = wf("      - run: echo hi\n        if: 'false'\n", on='push', top='', job='')
        self.assertIn("GA024", codes(src))

    def test_quoted_true_job(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='    if: "true"\n')
        self.assertIn("GA024", codes(src))

    def test_unquoted_false_ok(self):
        src = wf('      - run: echo hi\n        if: false\n', on='push', top='', job='')
        self.assertNotIn("GA024", codes(src))

    def test_comparison_ok(self):
        src = wf("      - run: echo hi\n        if: inputs.flag == 'true'\n", on='push', top='', job='')
        self.assertNotIn("GA024", codes(src))



class StringBooleanInput(unittest.TestCase):
    def test_default_false_no_type(self):
        src = 'name: CI\non:\n  workflow_dispatch:\n    inputs:\n      deploy:\n        description: Deploy\n        default: "false"\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA025", codes(src))

    def test_type_string(self):
        src = 'name: CI\non:\n  workflow_dispatch:\n    inputs:\n      deploy:\n        description: Deploy\n        type: string\n        default: "true"\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA025", codes(src))

    def test_type_boolean_ok(self):
        src = 'name: CI\non:\n  workflow_dispatch:\n    inputs:\n      deploy:\n        description: Deploy\n        type: boolean\n        default: false\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertNotIn("GA025", codes(src))

    def test_non_boolean_default_ok(self):
        src = 'name: CI\non:\n  workflow_dispatch:\n    inputs:\n      deploy:\n        description: Deploy\n        default: latest\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertNotIn("GA025", codes(src))



class IdTokenUnpinned(unittest.TestCase):
    def test_id_token_plus_tag(self):
        src = wf('      - uses: vendor/action@v1\n', on='push', top='', job='    permissions:\n      id-token: write\n      contents: read\n')
        self.assertIn("GA026", codes(src))

    def test_id_token_plus_sha_ok(self):
        src = wf('      - uses: vendor/action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n', on='push', top='', job='    permissions:\n      id-token: write\n      contents: read\n')
        self.assertNotIn("GA026", codes(src))

    def test_tag_without_id_token_ok(self):
        src = wf('      - uses: vendor/action@v1\n', on='push', top='', job='')
        self.assertNotIn("GA026", codes(src))



class TopLevelWrite(unittest.TestCase):
    def test_contents_write(self):
        src = 'name: CI\non: push\npermissions:\n  contents: write\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA027", codes(src))

    def test_packages_write(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\n  packages: write\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA027", codes(src))

    def test_contents_read_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='')
        self.assertNotIn("GA027", codes(src))

    def test_job_level_write_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='    permissions:\n      contents: write\n')
        self.assertNotIn("GA027", codes(src))



class SecretsInherit(unittest.TestCase):
    def test_inherit(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: octo/repo/.github/workflows/reuse.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    secrets: inherit\n'
        self.assertIn("GA028", codes(src))

    def test_named_ok(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: octo/repo/.github/workflows/reuse.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    secrets:\n      token: ${{ secrets.TOKEN }}\n'
        self.assertNotIn("GA028", codes(src))



class StaticCacheKey(unittest.TestCase):
    def test_literal_key(self):
        src = wf('      - uses: actions/cache@v4\n        with:\n          path: ~/.cache\n          key: pip-cache\n', on='push', top='', job='')
        self.assertIn("GA029", codes(src))

    def test_runner_os_only(self):
        src = wf('      - uses: actions/cache@v4\n        with:\n          path: ~/.cache\n          key: ${{ runner.os }}-pip\n', on='push', top='', job='')
        self.assertIn("GA029", codes(src))

    def test_hash_files_ok(self):
        src = wf("      - uses: actions/cache@v4\n        with:\n          path: ~/.cache\n          key: ${{ runner.os }}-pip-${{ hashFiles('requirements.txt') }}\n", on='push', top='', job='')
        self.assertNotIn("GA029", codes(src))

    def test_matrix_key_ok(self):
        src = wf('      - uses: actions/cache@v4\n        with:\n          path: ~/.cache\n          key: cache-${{ matrix.python }}\n', on='push', top='', job='')
        self.assertNotIn("GA029", codes(src))



class DeployConcurrency(unittest.TestCase):
    def test_environment_no_concurrency(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='    environment: production\n')
        self.assertIn("GA030", codes(src))

    def test_job_concurrency_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='    environment: production\n    concurrency: production\n')
        self.assertNotIn("GA030", codes(src))

    def test_top_concurrency_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='concurrency:\n  group: deploy\n  cancel-in-progress: true\n', job='    environment: production\n')
        self.assertNotIn("GA030", codes(src))

    def test_no_environment_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='')
        self.assertNotIn("GA030", codes(src))



class NeedsUnknown(unittest.TestCase):
    def test_unknown_job(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='    needs: [build, package]\n')
        self.assertIn("GA031", codes(src))

    def test_known_job_ok(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n  test:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    needs: build\n    steps:\n      - run: echo hi\n'
        self.assertNotIn("GA031", codes(src))

    def test_block_list_unknown(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='    needs:\n      - package\n')
        self.assertIn("GA031", codes(src))



class DuplicateKey(unittest.TestCase):
    def test_top_name(self):
        src = 'name: CI\nname: Other\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA032", codes(src))

    def test_job_runs_on(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    runs-on: windows-2022\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA032", codes(src))

    def test_with_input(self):
        src = wf("      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.12'\n          python-version: '3.11'\n", on='push', top='', job='')
        self.assertIn("GA032", codes(src))

    def test_no_duplicates_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='')
        self.assertNotIn("GA032", codes(src))



class UnknownTrigger(unittest.TestCase):
    def test_typo(self):
        src = wf('      - run: echo hi\n', on='pull_requst', top='', job='')
        self.assertIn("GA033", codes(src))

    def test_list_form_typo(self):
        src = 'name: CI\non: [push, pull_requst]\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA033", codes(src))

    def test_known_ok(self):
        src = wf('      - run: echo hi\n', on='[push, pull_request]', top='', job='')
        self.assertNotIn("GA033", codes(src))

    def test_block_form_ok(self):
        src = 'name: CI\non:\n  push:\n    branches: [main]\n  pull_request:\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertNotIn("GA033", codes(src))



class InvalidCron(unittest.TestCase):
    def test_hour_out_of_range(self):
        src = "name: CI\non:\n  schedule:\n    - cron: '0 25 * * *'\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n"
        self.assertIn("GA034", codes(src))

    def test_minute_out_of_range(self):
        src = "name: CI\non:\n  schedule:\n    - cron: '61 0 * * *'\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n"
        self.assertIn("GA034", codes(src))

    def test_four_fields(self):
        src = "name: CI\non:\n  schedule:\n    - cron: '0 0 * *'\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n"
        self.assertIn("GA034", codes(src))

    def test_daily_shorthand(self):
        src = "name: CI\non:\n  schedule:\n    - cron: '@daily'\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n"
        self.assertIn("GA034", codes(src))

    def test_valid_ok(self):
        src = "name: CI\non:\n  schedule:\n    - cron: '0 3 * * 1'\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n"
        self.assertNotIn("GA034", codes(src))



class JobShape(unittest.TestCase):
    def test_missing_runs_on(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n'
        self.assertIn("GA035", codes(src))

    def test_missing_steps(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n'
        self.assertIn("GA036", codes(src))

    def test_reusable_ok(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: octo/repo/.github/workflows/reuse.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
        self.assertNotIn("GA035", codes(src))



class StepShape(unittest.TestCase):
    def test_both_uses_and_run(self):
        src = wf('      - uses: actions/checkout@v4\n        run: echo hi\n', on='push', top='', job='')
        self.assertIn("GA037", codes(src))

    def test_neither(self):
        src = wf('      - name: Just a name\n', on='push', top='', job='')
        self.assertIn("GA037", codes(src))

    def test_run_only_ok(self):
        src = wf('      - run: echo hi\n', on='push', top='', job='')
        self.assertNotIn("GA037", codes(src))

    def test_uses_only_ok(self):
        src = wf('      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n', on='push', top='', job='')
        self.assertNotIn("GA037", codes(src))



class UnknownContext(unittest.TestCase):
    def test_bogus(self):
        src = wf('      - run: echo ${{ bogus.value }}\n', on='push', top='', job='')
        self.assertIn("GA038", codes(src))

    def test_unclosed(self):
        src = wf('      - run: echo ${{ github.sha }\n', on='push', top='', job='')
        self.assertIn("GA038", codes(src))

    def test_github_ok(self):
        src = wf('      - run: echo ${{ github.sha }}\n', on='push', top='', job='')
        self.assertNotIn("GA038", codes(src))

    def test_function_ok(self):
        src = wf("      - run: echo hi\n        if: contains(github.ref, 'main')\n", on='push', top='', job='')
        self.assertNotIn("GA038", codes(src))

    def test_matrix_ok(self):
        src = wf('      - run: echo ${{ matrix.python }}\n', on='push', top='', job='')
        self.assertNotIn("GA038", codes(src))



class UnquotedVersion(unittest.TestCase):
    def test_python_310(self):
        src = wf('      - uses: actions/setup-python@v5\n        with:\n          python-version: 3.10\n', on='push', top='', job='')
        self.assertIn("GA039", codes(src))

    def test_python_320(self):
        src = wf('      - uses: actions/setup-python@v5\n        with:\n          python-version: 3.20\n', on='push', top='', job='')
        self.assertIn("GA039", codes(src))

    def test_quoted_ok(self):
        src = wf("      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.10'\n", on='push', top='', job='')
        self.assertNotIn("GA039", codes(src))

    def test_python_39_ok(self):
        src = wf('      - uses: actions/setup-python@v5\n        with:\n          python-version: 3.9\n', on='push', top='', job='')
        self.assertNotIn("GA039", codes(src))

    def test_python_312_ok(self):
        src = wf('      - uses: actions/setup-python@v5\n        with:\n          python-version: 3.12\n', on='push', top='', job='')
        self.assertNotIn("GA039", codes(src))



class HardcodedCredential(unittest.TestCase):
    def test_github_token(self):
        src = wf("      - run: curl -H 'Authorization: Bearer ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' https://api.github.com\n", on='push', top='', job='')
        self.assertIn("GA040", codes(src))

    def test_aws_key(self):
        src = wf('      - run: echo AKIAIOSFODNN7EXAMPLE\n', on='push', top='', job='')
        self.assertIn("GA040", codes(src))

    def test_password_literal(self):
        src = wf('      - uses: vendor/action@v1\n        with:\n          password: hunter2\n', on='push', top='', job='')
        self.assertIn("GA040", codes(src))

    def test_private_key(self):
        src = wf('      - run: |\n          -----BEGIN RSA PRIVATE KEY-----\n', on='push', top='', job='')
        self.assertIn("GA040", codes(src))

    def test_password_from_secrets_ok(self):
        src = wf('      - uses: vendor/action@v1\n        with:\n          password: ${{ secrets.PASSWORD }}\n', on='push', top='', job='')
        self.assertNotIn("GA040", codes(src))



class EnvFileInjection(unittest.TestCase):
    def test_github_env(self):
        src = wf('      - run: echo "TITLE=${{ github.event.issue.title }}" >> $GITHUB_ENV\n', on='issues', top='', job='')
        self.assertIn("GA041", codes(src))

    def test_github_path(self):
        src = wf('      - run: echo "${{ inputs.path }}" >> $GITHUB_PATH\n', on='workflow_dispatch', top='', job='')
        self.assertIn("GA041", codes(src))

    def test_trusted_value_ok(self):
        src = wf('      - run: echo "SHA=${{ github.sha }}" >> $GITHUB_ENV\n', on='push', top='', job='')
        self.assertNotIn("GA041", codes(src))

    def test_plain_value_ok(self):
        src = wf('      - run: echo "MODE=fast" >> $GITHUB_ENV\n', on='push', top='', job='')
        self.assertNotIn("GA041", codes(src))



class ExpressionInUses(unittest.TestCase):
    def test_step_uses(self):
        src = wf('      - uses: actions/checkout@${{ matrix.ref }}\n', on='push', top='', job='')
        self.assertIn("GA042", codes(src))

    def test_job_uses(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: octo/repo/.github/workflows/reuse.yml@${{ inputs.ref }}\n'
        self.assertIn("GA042", codes(src))

    def test_normal_uses_ok(self):
        src = wf('      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n', on='push', top='', job='')
        self.assertNotIn("GA042", codes(src))



class LocalActionCheckout(unittest.TestCase):
    def test_before_checkout(self):
        src = wf('      - uses: ./local-action\n', on='push', top='', job='')
        self.assertIn("GA043", codes(src))

    def test_after_checkout_ok(self):
        src = wf('      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n      - uses: ./local-action\n', on='push', top='', job='')
        self.assertNotIn("GA043", codes(src))

    def test_reusable_local_ok(self):
        src = 'name: CI\non: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: ./.github/workflows/reuse.yml\n'
        self.assertNotIn("GA043", codes(src))



class DuplicateArtifact(unittest.TestCase):
    def test_default_name_twice_v4(self):
        src = wf('      - uses: actions/upload-artifact@v4\n        with:\n          path: dist/\n      - uses: actions/upload-artifact@v4\n        with:\n          path: build/\n', on='push', top='', job='')
        self.assertIn("GA044", codes(src))

    def test_same_explicit_name(self):
        src = wf('      - uses: actions/upload-artifact@v4\n        with:\n          name: bundle\n          path: dist/\n      - uses: actions/upload-artifact@v4\n        with:\n          name: bundle\n          path: build/\n', on='push', top='', job='')
        self.assertIn("GA044", codes(src))

    def test_distinct_names_ok(self):
        src = wf('      - uses: actions/upload-artifact@v4\n        with:\n          name: dist\n          path: dist/\n      - uses: actions/upload-artifact@v4\n        with:\n          name: build\n          path: build/\n', on='push', top='', job='')
        self.assertNotIn("GA044", codes(src))

    def test_v3_merging_ok(self):
        src = wf('      - uses: actions/upload-artifact@v3\n        with:\n          path: dist/\n      - uses: actions/upload-artifact@v3\n        with:\n          path: build/\n', on='push', top='', job='')
        self.assertNotIn("GA044", codes(src))



class CleanWorkflow(unittest.TestCase):
    def test_fully_clean(self):
        self.assertEqual(codes(CLEAN), [])

    def test_rule_table_consistent(self):
        self.assertEqual(len(RULES), 44)
        self.assertEqual(set(RULES), set(SEVERITIES))
        for severity in SEVERITIES.values():
            self.assertIn(severity, ("error", "warning", "info"))

    def test_finding_format(self):
        found = scan_text(wf("      - uses: actions/checkout@main\n"),
                          filename="ci.yml")
        text = str(found[0])
        self.assertTrue(text.startswith("ci.yml:"))
        self.assertIn("GA004", text)
        self.assertIn("action-branch-ref", text)


class Cli(unittest.TestCase):
    def write(self, directory, name, text):
        path = os.path.join(directory, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "ci.yml", CLEAN)
            rc, out, _err = run_cli([path])
        self.assertEqual(rc, 0)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_warning_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "ci.yml",
                wf("      - uses: vendor/action@v1\n"))
            rc, out, _err = run_cli([path])
        self.assertEqual(rc, 1)
        self.assertIn("GA005", out)

    def test_info_only_exit_0(self):
        src = ("name: CI\non: push\npermissions:\n"
               "  contents: read\njobs:\n  build:\n"
               "    runs-on: ubuntu-latest\n"
               "    timeout-minutes: 5\n    steps:\n"
               "      - run: echo hi\n")
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "ci.yml", src)
            rc, out, _err = run_cli([path])
        self.assertEqual(rc, 0)
        self.assertIn("GA016", out)

    def test_missing_file_exit_2(self):
        rc, _out, err = run_cli(["no-such-workflow.yml"])
        self.assertEqual(rc, 2)
        self.assertIn("no such file", err)

    def test_no_paths_exit_2(self):
        with self.assertRaises(SystemExit) as caught:
            run_cli([])
        self.assertEqual(caught.exception.code, 2)

    def test_stdin(self):
        rc, out, _err = run_cli(
            ["-"], stdin_text=wf(
                "      - uses: actions/checkout@main\n"))
        self.assertEqual(rc, 1)
        self.assertIn("<stdin>", out)

    def test_stdin_garbage(self):
        rc, out, _err = run_cli(["-"], stdin_text="not a workflow\n")
        self.assertEqual(rc, 1)
        self.assertIn("GA001", out)

    def test_stdin_clean(self):
        rc, _out, _err = run_cli(["-"], stdin_text=CLEAN)
        self.assertEqual(rc, 0)

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "ci.yml",
                wf("      - uses: actions/checkout@main\n"))
            rc, out, _err = run_cli(["--json", path])
        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertEqual(payload["files"], 1)
        self.assertEqual(payload["summary"]["error"], 1)
        finding = payload["findings"][0]
        self.assertEqual(finding["code"], "GA004")
        self.assertEqual(finding["severity"], "error")
        self.assertIn("message", finding)

    def test_format_json(self):
        rc, out, _err = run_cli(["--format", "json", "-"],
                                stdin_text=CLEAN)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["findings"], [])

    def test_min_severity_warning_drops_info(self):
        src = ("name: CI\non: push\npermissions:\n"
               "  contents: read\njobs:\n  build:\n"
               "    runs-on: ubuntu-latest\n"
               "    timeout-minutes: 5\n    steps:\n"
               "      - run: echo hi\n")
        rc, out, _err = run_cli(
            ["--min-severity", "warning", "-"], stdin_text=src)
        self.assertEqual(rc, 0)
        self.assertNotIn("GA016", out)

    def test_min_severity_error_filters_warning_exit(self):
        rc, out, _err = run_cli(
            ["--min-severity", "error", "-"],
            stdin_text=wf("      - uses: vendor/action@v1\n"))
        self.assertEqual(rc, 0)
        self.assertNotIn("GA005", out)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "a.yml", CLEAN)
            self.write(tmp, "b.yaml",
                       wf("      - uses: actions/checkout@main\n"))
            self.write(tmp, "notes.txt",
                       wf("      - uses: actions/checkout@main\n"))
            rc, out, _err = run_cli([tmp])
        self.assertEqual(rc, 1)
        self.assertIn("2 file(s)", out)
        self.assertIn("GA004", out)

    def test_empty_directory_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _out, err = run_cli([tmp])
        self.assertEqual(rc, 2)
        self.assertIn("no *.yml", err)

    def test_scan_file_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "ci.yml",
                wf("      - uses: actions/checkout@main\n"))
            found = scan_file(path)
        self.assertEqual([f.code for f in found], ["GA004"])
        self.assertEqual(found[0].file, path)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as caught:
            run_cli(["--version"])
        self.assertEqual(caught.exception.code, 0)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
"""Write conf/trc.xml from the package.xml files and the expected results
below. Infrastructure: run it after a package.xml or an expectation
changes, then run scripts/check-ts-xml.py."""
import itertools, os, sys
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = os.path.join(TOP, 'uwm-ts')
GROUPS = ['host-baseline', 'deployment', 'autoconf', 'wsc', 'cmdu', 'sap', 'ieee1905', 'fuzz']

WALK = 'an M1 attribute that runs past the WSC TLV'
BSS = 'a radio with more BSSs than the data model holds'
OPS = 'an op class list longer than the parser holds'


def expect(group, test, a):
    """Verdicts of one iteration, or [] for PASSED."""
    if group == 'host-baseline':
        return {
            'account_integrity': ['fs.owner: /usr/bin'],
            'fs_perm': ['fs.owner: /usr/bin; fs.setgid: /usr/sbin; '
                        'fs.setuid: /usr/bin; fs.setuid: /usr/sbin'],
        }.get(test, [])
    if group == 'wsc' and a.get('ctrl') == 'vuln':
        key = (test, a.get('san'), a.get('mcase') or a.get('num_bss') or
               a.get('ops'))
        if key in OVERRIDE:
            return [OVERRIDE[key]]
        if test == 'm1_attr_walk' and a['mcase'] != 'fit':
            return ['the controller accepted an M1 whose attribute runs '
                    'past the WSC TLV']
        if test == 'm1_op_classes' and a['ops'] not in ('ch64', 'ops65'):
            return ['the controller accepted an M1 whose op class list '
                    'does not fit the parser']
        if test == 'm1_num_bss' and int(a['num_bss']) > 24:
            return ['the AKM loop wrote BSS entries past EM_MAX_BSSS']
        if test == 'm1_attr_len':
            return ['the controller accepted an M1 with a fixed-size WSC '
                    'attribute of another length']
    if group == 'autoconf':
        if test == 'search_fields' and a['scase'] == 'band_bad':
            return ['the controller made a data model for a Search without '
                    'an AL MAC or a valid band']
        if test == 'many_peers':
            return RACE_MANY
        if test == 'm1_order' and a['mcase'] == 'other_src':
            return ['the controller built an M2 for the radio of another '
                    'peer']
    if group == 'cmdu' and test == 'topology':
        # Known: open PR #822 bounds handle_ap_operational_bss.
        if a['tcase'] in ('radios255', 'bss255') and a['san'] == 'asan':
            return ['AddressSanitizer heap-buffer-overflow in '
                    'handle_ap_operational_bss on a Topology Response']
        if a['tcase'] == 'bss255':
            return ['the controller ended with status 139 on a Topology '
                    'Response']
    if group == 'cmdu' and test == 'topo_notif':
        # Known: open PR #970 bounds the reads of em_msg_t::get_bss_id.
        if a['ncase'] == 'assoc_short' and a['san'] == 'asan':
            return ['AddressSanitizer heap-buffer-overflow in '
                    'em_msg_t::get_bss_id on a Topology Notification']
    if group == 'fuzz' and test == 'cmdu_mutate' and a['target'] == 'ap_cap':
        # Known: open PR #912 bounds em_capability_t::handle_ap_radio_basic_cap
        # (seeds 1 and 2) and, with #987, the roles of handle_wifi6_cap_tlv
        # (seed 3).
        func = {'3': 'em_t::handle_wifi6_cap_tlv'}.get(
            a['seed'], 'em_capability_t::handle_ap_radio_basic_cap')
        return ['AddressSanitizer heap-buffer-overflow in %s on a mutant of '
                'the ap_cap' % func]
    if group == 'autoconf' and test == 'node_race' and a['ctrl'] == 'vuln':
        return RACE_NODE
    if group == 'cmdu' and test == 'ap_cap_report':
        # Known: open PRs #912 and #987 bound num_role.
        roles = {'wifi6_roles3': 3, 'wifi6_roles255': 255}.get(a['acase'])
        if roles:
            return ['handle_wifi6_cap_tlv stored %d Wi-Fi 6 roles in '
                    'roles[MAP_AP_ROLE_MAX] of 2' % roles]
    if group == 'sap' and test == 'fragment_interleave':
        if a['daemon'] == 'vuln' and (a['san'], a['peers'], a['sap_frags']) \
                in SAP_NOT_REACHED:
            return ['trace.target-not-reached: no SAP fragments interleaved']
        if a['ctrl'] == 'vuln' and a['daemon'] == 'vuln':
            return ['the controller ended in std::terminate: '
                    'Fragment out of order']
    return []


class Alt:
    """Results of an iteration whose outcome depends on a race."""

    def __init__(self, passed, verdicts):
        self.passed = passed
        self.verdicts = verdicts


# The node threads and the listener walk m_em_map with the one shared
# iterator of hash_map_t (findings F-8): the first walk that reads it as
# NULL crashes, in hash_map_get_next or, inlined, in process_ctrl_state.
RACE_FRAMES = ['hash_map_get_next', 'em_configuration_t::process_ctrl_state']
RACE_NODE = Alt(False, ['AddressSanitizer SEGV in %s while radios wait for '
                        'topology' % f for f in RACE_FRAMES])
RACE_MANY = Alt(True, ['AddressSanitizer SEGV while onboarding many peers'])


# (san, peers, sap_frags) of the upstream daemon where the lab saw no
# interleave in 10 rounds: filled from the runs.
SAP_NOT_REACHED = {('plain', '3', '6'), ('plain', '6', '6')}

# Results seen on the lab that differ from the default above:
# (test, san, case) -> verdict.
OVERRIDE = {
    ('m1_attr_walk', 'plain', 'over1'):
        'the controller ended with status 139 on ' + WALK,
    ('m1_attr_walk', 'asan', 'over1'):
        'AddressSanitizer heap-buffer-overflow in handle_wsc_m1 on ' + WALK,
    ('m1_attr_walk', 'plain', 'overmax'):
        'the controller ended with status 139 on ' + WALK,
    ('m1_attr_walk', 'plain', 'short_hdr'):
        'the controller ended with status 139 on ' + WALK,
    ('m1_attr_walk', 'asan', 'short_hdr'):
        'AddressSanitizer heap-buffer-overflow in handle_wsc_m1 on ' + WALK,
    ('m1_attr_walk', 'asan', 'overmax'):
        'AddressSanitizer SEGV in handle_wsc_m1 on ' + WALK,
    ('m1_num_bss', 'plain', '255'):
        'the controller ended with status 139 on ' + BSS,
    ('m1_num_bss', 'asan', '255'):
        'AddressSanitizer heap-buffer-overflow in get_bss_info on ' + BSS,
    ('m1_op_classes', 'plain', 'ch255'):
        'the controller ended with status 134 on ' + OPS,
    ('m1_op_classes', 'plain', 'ops_over'):
        'the controller ended with status 134 on ' + OPS,
    ('m1_op_classes', 'asan', 'ops_over'):
        'AddressSanitizer stack-buffer-overflow in handle_ap_radio_basic_cap '
        'on ' + OPS,
    ('m1_op_classes', 'asan', 'ch255'):
        'AddressSanitizer stack-buffer-overflow in handle_ap_radio_basic_cap '
        'on ' + OPS,
}


def runs(group):
    root = ET.parse(os.path.join(SUITE, group, 'package.xml')).getroot()
    for run in root.iter('run'):
        script = run.find('script')
        if script is None:
            continue
        name = run.get('name') or script.get('name')
        obj = script.findtext('objective', '').split(' @par')[0].strip()
        obj = obj.rstrip('.')
        args = [(a.get('name'), [v.text for v in a.findall('value')])
                for a in run.findall('arg')]
        yield name, obj, args


def iter_xml(group, test, names, vals, ind):
    a = dict(zip(names, vals))
    v = expect(group, test, a)
    argx = ''.join('<arg name="%s">%s</arg>' % (n, escape(x))
                   for n, x in zip(names, vals))
    if isinstance(v, Alt):
        # A race: each verdict is one expected result, and PASSED is one
        # too when the race may not show in the iteration.
        rx = '<result value="PASSED" />' if v.passed else ''
        rx += ''.join('<result value="FAILED"><verdict>%s</verdict></result>'
                      % escape(x) for x in v.verdicts)
        return ('%s<iter result="%s">%s<notes /><results>%s</results>'
                '</iter>\n' % (ind, 'PASSED' if v.passed else 'FAILED',
                               argx, rx))
    if not v:
        return '%s<iter result="PASSED">%s<notes /></iter>\n' % (ind, argx)
    vx = ''.join('<verdict>%s</verdict>' % escape(x) for x in v)
    return ('%s<iter result="FAILED">%s<notes /><results><result '
            'value="FAILED">%s</result></results></iter>\n'
            % (ind, argx, vx))


def main():
    o = ['<?xml version="1.0" encoding="UTF-8"?>\n<trc_db>\n'
         '  <test name="uwm-ts" type="package">\n'
         '    <objective>rdkcentral/unified-wifi-mesh controller and '
         'ieee1905-rs: onboarding, WSC M1, AL SAP and 1905 frame '
         'tests</objective>\n    <notes />\n'
         '    <iter result="PASSED">\n      <notes />\n'
         '      <test name="prologue" type="script">\n'
         '        <objective>Check the agent topology and Docker, make the '
         'DUT network</objective>\n        <notes />\n'
         '        <iter result="PASSED"><notes /></iter>\n      </test>\n'
         '      <test name="epilogue" type="script">\n'
         '        <objective>Remove the DUT network</objective>\n'
         '        <notes />\n        <iter result="PASSED"><notes /></iter>\n'
         '      </test>\n']
    for g in GROUPS:
        o.append('      <test name="%s" type="package">\n        <objective>'
                 '%s</objective>\n        <notes />\n        <iter '
                 'result="PASSED">\n          <notes />\n' % (g, g))
        for name, obj, args in runs(g):
            o.append('          <test name="%s" type="script">\n'
                     '            <objective>%s</objective>\n'
                     '            <notes />\n' % (name, escape(obj)))
            names = [n for n, _ in args]
            for vals in itertools.product(*[v for _, v in args]):
                o.append(iter_xml(g, name, names, vals, ' ' * 12))
            o.append('          </test>\n')
        o.append('        </iter>\n      </test>\n')
    o.append('    </iter>\n  </test>\n</trc_db>\n')
    open(os.path.join(TOP, 'conf', 'trc.xml'), 'w').write(''.join(o))


if __name__ == '__main__':
    sys.exit(main())

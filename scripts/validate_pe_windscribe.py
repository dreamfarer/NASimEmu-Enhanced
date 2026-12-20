#!/usr/bin/env python3
"""Fixed-policy step-through — Windows privilege escalation path.

Targets target10 (192.168.1.100 = subnet 1, host 0) which runs
WordPress/Ninja Forms and Windscribe, playing:
  service_scan → e_wp_ninja → process_scan → pe_windscribe.

Prerequisites:
  - target10 (metasploitable3-win2k8) running
  - attacker VM running (msfrpcd on 55553, HTTP payload server on 8000)
  - port 4444 free on target10
  - WindscribeService in a clean state (restart it if a previous privesc
    attempt left the named pipe stale)
  - PHP temp dir writable: icacls C:\\Windows\\ServiceProfiles\\LocalService
    \\AppData\\Local\\Temp /grant Everyone:F
  - no stale MSF sessions
"""
import logging
import os
import sys
import time

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(name)s %(levelname)s %(message)s',
)
logger = logging.getLogger('fixed_policy')

import nasimemu_enhanced  # noqa: E402
import gymnasium as gym

SCENARIO = os.path.join(
    os.path.dirname(__file__), os.pardir,
    'scenarios', 'xs_entry_dmz_one_subnet.v2.yaml',
)

logger.info('Creating NASimEmu-v0 in emulation mode')
env = gym.make('NASimEmu-v0', scenario_name=SCENARIO, emulate=True, fully_obs=True)

obs, info = env.reset(seed=42)
actions = info['actions']

logger.info('Action catalogue:')
action_by_name = {}
for a in actions:
    name = a.get('name', a['type'])
    action_by_name[name] = a['id']
    logger.info('  %2d  %s', a['id'], name)

TARGET = (1, 0)  # 192.168.1.100


def do_step(label, action_id):
    action = [TARGET[0], TARGET[1], action_id]
    logger.info('=== %s  action=%s ===', label, action)
    obs, reward, terminated, truncated, step_info = env.step(action)
    logger.info('  reward=%.2f  success=%s  access=%s  value=%s',
                reward, step_info.get('success'), step_info.get('access'),
                step_info.get('value'))
    return obs, reward, terminated, truncated, step_info


# --- 1. Service scan ---
obs, r, _, _, si = do_step('service_scan', action_by_name['ServiceScan'])

# --- 2. Exploit WordPress Ninja Forms ---
for attempt in range(5):
    obs, r, _, _, si = do_step('e_wp_ninja (attempt %d)' % (attempt + 1),
                                action_by_name['e_wp_ninja'])
    if si.get('success'):
        break
    logger.warning('  wp_ninja exploit failed, waiting 15s before retry...')
    time.sleep(15)

if not si.get('success'):
    logger.error('wp_ninja exploit failed after 5 attempts — aborting')
    sys.exit(1)
logger.info('wp_ninja exploit succeeded')

# --- 3. Process scan ---
obs, r, _, _, si = do_step('process_scan', action_by_name['ProcessScan'])

# --- 4. Privilege escalation pe_windscribe ---
logger.info('Running pe_windscribe...')
obs, r, _, _, si = do_step('pe_windscribe', action_by_name['pe_windscribe'])
logger.info('pe_windscribe: success=%s  access=%s  value=%s  reward=%.2f',
            si.get('success'), si.get('access'), si.get('value'), r)

if si.get('success'):
    logger.info('SUCCESS — pe_windscribe succeeded on target10')
else:
    logger.error('pe_windscribe FAILED')
    sys.exit(1)

env.close()
logger.info('Done.')

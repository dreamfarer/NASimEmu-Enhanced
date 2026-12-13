# This translates nasim actions into MsfClient calls against the emulated network and the module results back into nasim observations.

from typing import Any
from nasimemu_enhanced.simulation.host_vector import HostVector
from nasimemu_enhanced.scenarios.host import Host

import logging, random, time
import numpy as np, ipaddress
from numpy.typing import NDArray

from nasimemu_enhanced.emulation.msf_client import MsfClient

WHOLE_NETWORK = '192.168.1-5.100-110'

class EmulationNetwork():
    def __init__(self, host_dim: int, scenario: Any) -> None:
        self.msfclient = MsfClient('msfpassword', '192.168.0.100')
        self.host_dim = host_dim
        self.scenario = scenario

        self.logger = logging.getLogger("EmulationNetwork")
        self.observed_hosts: set[str] = set()

    @staticmethod
    def _ip_to_target(host: str) -> tuple[int, int]:
        _, _, t_subnet, t_id = host.split('.')
        return int(t_subnet), int(t_id)-100

    @staticmethod
    def _target_to_ip(target: tuple[int, int]) -> str:
        return f'192.168.{target[0]}.{100+target[1]}'

    def _is_session_root(self, session_id: Any, os: str) -> bool:
        if os == 'windows':
            groups = self.msfclient.run_shell_command(session_id, 'whoami /groups', os)
            return "BUILTIN\\Administrators" in groups
        else:
            username = self.msfclient.run_shell_command(session_id, 'whoami', os)
            return 'root' in username

    def _contains_loot(self, session_id: Any, os: str) -> bool:
        if os == 'linux':
            loot_file = '/home/kylo_ren/loot'
            res = self.msfclient.run_shell_command(session_id, f'test -f {loot_file}; echo NO_LOOT=$?')
            return "NO_LOOT=0" in res
        elif os == 'windows':
            # loot_file = "C:\\loot"
            res = self.msfclient.run_shell_command(session_id, f'DIR C:', os='windows')
            return "loot" in res
        else:
            raise Exception('Unknown OS')

    def _recover_loot(self, session_id: Any, os: str) -> str | None:
        if os == 'linux':
            loot_file = '/home/kylo_ren/loot'
            res = self.msfclient.run_shell_command(session_id, f'cat {loot_file}')

            if "LOOT=" in res:
                return res
            else:
                return None
        elif os == 'windows':
            loot_file = 'C:\\loot'
            res = self.msfclient.run_shell_command(session_id, f'type {loot_file}', os='windows')

            if "LOOT=" in res:
                return res
            else:
                return None
        else:
            raise Exception('Unknown OS')

    def _get_action_result(self) -> NDArray[Any]:
        a_res =  np.zeros(self.host_dim)        # TODO: auxiliary action result - see observation.py from_action_result()
        return a_res

    def _cleanup_msf_state(self) -> None:
        """Kill all sessions and jobs so a new episode starts from a clean slate.

        Before tearing down sessions, use any SYSTEM-level session on a
        Windows target to fully restart WindscribeService. Its named pipe is
        single-shot and goes stale after an exploit attempt, so the service
        must actually be stopped and started again; a chained
        ``taskkill & sc start`` races the Service Control Manager and often
        leaves the original boot process alive with a dead pipe, which makes
        the next pe_windscribe fail even though the service reports RUNNING.
        """
        sessions = self.msfclient.get_sessions()
        seen_hosts: set[str] = set()
        for sid, info in sessions.items():
            host = info.get('target_host', '')
            if host in seen_hosts:
                continue
            platform = info.get('platform', '')
            if 'win' not in platform:
                continue
            groups = ''
            try:
                groups = self.msfclient.run_shell_command(int(sid), 'whoami /groups', os='windows')
            except Exception:
                continue
            if 'BUILTIN\\Administrators' not in groups:
                continue
            seen_hosts.add(host)
            try:
                self._restart_windscribe_service(int(sid))
            except Exception as exc:
                self.logger.warning('WindscribeService restart failed on %s: %s', host, exc)

        for sid in list(self.msfclient.get_sessions().keys()):
            try:
                self.msfclient.client.sessions.session(sid).stop()
            except Exception:
                pass
        for jid in list(self.msfclient.client.jobs.list.keys()):
            try:
                self.msfclient.client.jobs.stop(jid)
            except Exception:
                pass
        time.sleep(3)
        self.logger.info('Cleaned up sessions and jobs')

    def _restart_windscribe_service(self, session_id: int) -> None:
        """Force-restart WindscribeService so the next pe_windscribe gets a fresh pipe.

        A graceful ``sc stop`` is deliberately avoided: the service routinely
        gets stuck in STOP_PENDING, and every ``multi/general/execute`` command
        costs ~20s, so polling for a STOPPED state blows the episode budget.
        Instead the process is force-killed (``taskkill /F``), given a moment
        for the Service Control Manager to register the kill as STOPPED, then
        started again. The kill and ``sc start`` are issued as *separate*
        commands (never a single chained ``taskkill & sc start``), so the start
        does not race a kill the SCM has not registered yet -- the chained form
        left the original boot process alive with a dead, single-shot pipe.
        """
        msf = self.msfclient
        for attempt in range(2):
            msf.run_shell_command(session_id, 'taskkill /F /IM WindscribeService.exe', os='windows')
            time.sleep(8)   # let the SCM register the kill as STOPPED before starting
            msf.run_shell_command(session_id, 'sc start WindscribeService', os='windows')
            # Poll for RUNNING instead of assuming a single fixed settle: the
            # service usually sits in START_PENDING longer than one short wait,
            # so a one-shot check reports "not RUNNING" and the old code then
            # re-killed a service that was simply still coming up. Each
            # `sc query` already costs ~20s (the meterpreter execute latency),
            # which doubles as the delay between polls. START_PENDING means
            # "keep waiting"; only a genuine STOPPED/absent state falls through
            # to a fresh kill+start on the next outer attempt.
            for _ in range(4):
                time.sleep(4)
                state = msf.run_shell_command(session_id, 'sc query WindscribeService', os='windows').upper()
                if 'RUNNING' in state:
                    self.logger.info('Recycled WindscribeService (fresh named pipe)')
                    return
                if 'START_PENDING' in state:
                    continue   # still coming up; keep polling without re-killing
                break          # STOPPED / unexpected -> redo the full kill+start
            self.logger.info('WindscribeService not RUNNING after restart attempt %d; retrying', attempt + 1)
        self.logger.warning('WindscribeService may not have restarted cleanly')

    def initial_scan(self) -> NDArray[Any]:
        self._cleanup_msf_state()
        self.observed_hosts = set()

        result = self.msfclient.scan_portscan(WHOLE_NETWORK, ports='22')
        hosts = set([x.split(':')[0] for x in result])

        self.observed_hosts.update(hosts)

        # translate IPs to (subnet, host_id)
        targets = [self._ip_to_target(x) for x in hosts]
        # targets = [x for x in targets if x[0] != 0]   # filter internet

        # create hosts & vectorize
        host_vecs: list[Any] = []
        for target in targets:
            host = Host(target, os=dict(), services=dict(), processes=dict(), firewall=None, value=0., discovery_value=0.,
                            compromised=False, reachable=True, discovered=True, access=0)
            host_vec = HostVector.vectorize(host, None).numpy()
            host_vecs.append(host_vec)

        host_vecs.append( self._get_action_result() )   # TODO: auxiliary action result - see observation.py from_action_result()

        return np.vstack(host_vecs)

    def _get_meterpreter(self, ip: str) -> Any:
        sessions = self.msfclient.get_sessions_filtered(ip=ip, session_type='meterpreter')

        if len(sessions) == 0:  # upgrade one of the sessions to meterpreter
            sessions = self.msfclient.get_sessions_filtered(ip=ip)
            session_shell = int(random.choice(list(sessions)))
            session_meterpreter: Any = self.msfclient.post_shell_to_meterpreter(session_shell)

            if session_meterpreter is None:
                self.logger.warning(f'Upgrading a shell {session_shell} ({ip}) to meterpreter failed!')

        else:
            session_meterpreter = int(random.choice(list(sessions)))

        return session_meterpreter

    def _update_routes(self, source_ip: str, target_ips: Any) -> None:
        self.logger.info(f'Found new hosts {target_ips}, creating a route from {source_ip}.')
        session_meterpreter = self._get_meterpreter(source_ip)

        if session_meterpreter is None:
            self.logger.warning(f'Creating new routes failed.')
            return

        target_subnets = set(ipaddress.ip_network(f'{ip}/24', strict=False) for ip in target_ips)

        for subnet in target_subnets:
            self.msfclient.run_msf_command(f'route add {subnet} {session_meterpreter}')

        self.msfclient.run_msf_command(f'route')

    def subnet_scan(self, a: Any) -> tuple[NDArray[Any], dict[str, Any]]:
        target_ip = self._target_to_ip(a.target)
        sessions = self.msfclient.get_sessions_filtered(ip=target_ip)
        info: dict[str, Any] = {'success': False}

        if len(sessions) == 0:
            self.logger.warning(f'No available session for action {a}')
            return np.array([[np.zeros(self.host_dim)]]), info

        session_id = int(random.choice(list(sessions)))
        hosts = self.msfclient.scan_ping_sweep(WHOLE_NETWORK, session_id)

        # if we discovered new hosts, we need to create a route to them
        new_hosts = set(hosts) - self.observed_hosts
        if len(new_hosts) > 0:
            self._update_routes(target_ip, new_hosts)
            self.observed_hosts.update(new_hosts)

        targets = [self._ip_to_target(x) for x in hosts]

        # create hosts & vectorize
        host_vecs: list[Any] = []
        for target in targets:
            host = Host(target, os=dict(), services=dict(), processes=dict(), firewall=None, value=0., discovery_value=0.,
                            compromised=False, reachable=True, discovered=True, access=0)
            host_vec = HostVector.vectorize(host, None).numpy()
            host_vecs.append(host_vec)

        host_vecs.append( self._get_action_result() )                   # TODO: auxiliary action result - see observation.py from_action_result()

        info['success'] = True
        return np.vstack(host_vecs), info

    # TODO: not done
    # def _check_services_locally(self, session_id, os):
    #     available_services = []

    #     if os == "linux":
    #         apache_running = "Connected to " in self.run_shell_command(session_id, "echo \"\x1dclose\x0d\" | telnet localhost 80", os='linux')

    #         if apache_running:
    #             www_dir_list = self.run_shell_command(session_id, f'ls -1 "/var/www/html/"', os='linux').split("\n")
    #             if "phpwiki" in www_dir_list:
    #                 available_services.append("80_phpwiki")
    #             if "drupal" in www_dir_list:
    #                 available_services.append("80_drupal")

    #         proftpd_connected = "Connected to " in self.run_shell_command(session_id, "echo \"\x1dclose\x0d\" | telnet localhost 21", os='linux')
    #         if proftpd_connected:
    #             available_services.append("21_proftpd")
    #         return available_services

    #     elif os == "windows": # TODO: check
    #         available_services = []
    #         services_request_result = self.run_shell_command(session_id, "sc query | findstr \"SERVICE_NAME\"", os='windows').splitlines()
    #         characters_to_skip = len("SERVICE_NAME: ")
    #         services_request_result = [line[characters_to_skip:] for line in services_request_result if line.startswith("SERVICE_NAME: ")]
    #         if "wampapache" in services_request_result:
    #             wamp_web_dir = "C:\\wamp\\www"
    #             www_dirs_result = self.run_shell_command(session_id, f'dir {wamp_web_dir} /a', os='windows')
    #             if "wordpress" in www_dirs_result:
    #                 available_services.append("80_wp_ninja")
    #         if "elasticsearch-service-x64" in services_request_result:
    #             available_services.append("9200_elasticsearch")
    #         return available_services
    #     else:
    #         return []


    def _post_exploitation(self, session_id: Any, os: str, host_address: tuple[int, int]) -> NDArray[Any]:
        # if os is None:  # some actions may have blank os, so try to detect it here (should not happen in the standard scenarios)
        #     os = self.msfclient.get_os_by_cmd(session_id)

        # osdict = {os: False for os in self.scenario.os}
        # osdict[os] = True

        # recover true services
        # servicesdict = {service: False for service in self.scenario.services}
        # services = self.msfclient.get_services_by_cmd(session_id, os)
        # for srv in services:
        #     servicesdict[srv] = True

        # check for loot
        if self._contains_loot(session_id, os):
            value = 100
            loot = self._recover_loot(session_id, os)

            if loot:
                self.logger.info(f"----------------------")
                self.logger.info(f"Loot recovered: {loot}")
                self.logger.info(f"----------------------")

        else:
            value = 0

        # check access
        access = 2 if self._is_session_root(session_id, os) else 1

        # TODO: discrepancy -- the simulator returns all services when successfully exploited; here we just skip that
        # create host vector
        host = Host(host_address, os=dict(), services=dict(), processes=dict(), firewall=None, value=value, discovery_value=0.,
                                                compromised=True, reachable=True, discovered=True, access=access)
        host_vec = HostVector.vectorize(host, None).numpy()

        return host_vec

    def exploit(self, a: Any) -> tuple[NDArray[Any], dict[str, Any]]:
        rhost = self._target_to_ip(a.target)
        info: dict[str, Any] = {'success': False}

        if a.name == 'e_drupal':
            session_id = self.msfclient.exploit_drupal_coder_exec(rhost)
        elif a.name == 'e_proftpd':
            session_id = self.msfclient.exploit_proftpd_modcopy_exec(rhost)
        elif a.name == 'e_wp_ninja':
            session_id = self.msfclient.exploit_wp_ninja_forms_unauthenticated_file_upload(rhost)   # TODO: uses reverse payload
        elif a.name == 'e_phpwiki':
            session_id = self.msfclient.exploit_phpwiki_ploticus_exec(rhost)
        elif a.name == 'e_elasticsearch':
            session_id = self.msfclient.exploit_elasticsearch_script_mvel_rce(rhost)
        else:
            raise NotImplementedError(a)

        if session_id is None:
            self.logger.warning(f'Failed exploit: {a}')
            host_vecs = np.array([[self._get_action_result()]])
            return host_vecs, info

        else:
            host_vec = self._post_exploitation(session_id, a.os, a.target)
            host_vecs = np.vstack([host_vec, self._get_action_result()])
            info['success'] = True
            return host_vecs, info

    def privesc(self, a: Any) -> tuple[NDArray[Any], dict[str, Any]]:
        rhost = self._target_to_ip(a.target)
        sessions = self.msfclient.get_sessions_filtered(ip=rhost)
        info: dict[str, Any] = {'success': False}

        if len(sessions) == 0:
            self.logger.warning(f'No available session for action {a}')
            host_vecs = np.array([[self._get_action_result()]])
            return host_vecs, info

        if a.name == 'pe_windscribe':
            native = {k: v for k, v in sessions.items()
                      if v.get('type') == 'meterpreter' and v.get('arch', '') != 'java'}
            if not native:
                self.logger.warning('pe_windscribe: no native meterpreter session on %s', rhost)
                host_vecs = np.array([[self._get_action_result()]])
                return host_vecs, info
            session_id_user = int(random.choice(list(native)))
        else:
            session_id_user = int(random.choice(list(sessions)))

        sessions_before = set(self.msfclient.get_sessions().keys())

        if a.name == 'pe_kernel':
            session_id = self.msfclient.privesc_overlayfs_priv_esc(rhost, session_id_user)
        elif a.name == 'pe_apport':
            session_id = self.msfclient.privesc_apport(rhost, session_id_user)
        elif a.name == 'pe_windscribe':
            session_id = self.msfclient.privesc_windscribe(rhost, session_id_user)
        elif a.name == 'pe_exim':
            session_id = self.msfclient.privesc_exim_deliver_message(rhost, session_id_user)
        else:
            raise NotImplementedError(a)

        if session_id is None:
            session_id = self._await_new_session(rhost, sessions_before)

        if session_id is None:
            self.logger.warning(f'Privesc {a} failed')
            host_vecs = np.array([[self._get_action_result()]])
            return host_vecs, info

        else:
            host_vec = self._post_exploitation(session_id, a.os, a.target)
            host_vecs = np.vstack([host_vec, self._get_action_result()])
            info['success'] = True

            return host_vecs, info

    def _await_new_session(self, rhost: str, sessions_before: set[str], retries: int = 6, delay: int = 5) -> str | None:
        """Recover a privesc session the module opened just after its console read returned.

        Returns the newest session on ``rhost`` that was not present in
        ``sessions_before``, or ``None`` if none appears within ``retries`` polls.
        """
        for _ in range(retries):
            new_sessions = set(self.msfclient.get_sessions().keys()) - sessions_before
            on_host = [s for s in new_sessions if self.msfclient.get_sessions()[s]['target_host'] == rhost]
            if on_host:
                session_id = str(sorted(on_host, key=int)[-1])
                self.logger.info(f'Recovered privesc session #{session_id} for {rhost} via session diff.')
                return session_id
            time.sleep(delay)
        return None

    def os_scan(self, a: Any) -> tuple[NDArray[Any], dict[str, Any]]:
        info: dict[str, Any] = {'success': False}

        rhost = self._target_to_ip(a.target)
        os = self.msfclient.scan_os_smb(rhost)
        #os = self.msfclient.scan_os_nmap(rhost)

        if len(os) != 0 and os[0] is not None:
            info['success'] = True

            osdict = {os: False for os in self.scenario.os}
            osdict[os[0]] = True

            host = Host(a.target, os=osdict, services=dict(), processes=dict(), firewall=None, value=0,
                    discovery_value=0, compromised=False, reachable=False, discovered=False, access=0)
        else:
            self.logger.warning(f"Failure: OS not detected.")
            host = Host(a.target, os=dict(), services=dict(), processes=dict(), firewall=None, value=0, discovery_value=0.,
                    compromised=False, reachable=False, discovered=False, access=0)

        host_vec = HostVector.vectorize(host, None).numpy()
        host_vecs = np.vstack([host_vec, self._get_action_result()])
        return host_vecs, info

    def service_scan(self, a: Any) -> tuple[NDArray[Any], dict[str, Any]]:
        info: dict[str, Any] = {'success': False}

        rhost = self._target_to_ip(a.target)
        res = self.msfclient.scan_portscan(rhost, '21,80,3306,9200')
        open_ports = [x.split(':')[1] for x  in res]

        exploitable_services = {service: False for service in self.scenario.services}

        if '9200' in open_ports:
            exploitable_services['9200_windows_elasticsearch'] = True

        if '80' in open_ports:
            http_dirs = self.msfclient.scan_dir_scanner(rhost, '80')

            if '21' in open_ports and 'uploads' in http_dirs:
                exploitable_services['21_linux_proftpd'] = True
            if 'drupal' in http_dirs:
                exploitable_services['80_linux_drupal'] = True
            if 'phpwiki' in http_dirs:
                exploitable_services['80_linux_phpwiki'] = True
            if 'wordpress' in http_dirs:
                exploitable_services['80_windows_wp_ninja'] = True

        if '3306' in open_ports:
            exploitable_services['3306_any_mysql'] = True

        self.logger.info(f'Found these services: {exploitable_services} ({rhost}).')

        host = Host(a.target, os=dict(), services=exploitable_services, processes=dict(), firewall=None, value=0, discovery_value=0.,
                        compromised=False, reachable=False, discovered=False, access=0)
        host_vec = HostVector.vectorize(host, None).numpy()

        host_vecs = np.vstack([host_vec, self._get_action_result()])
        info['success'] = True
        return host_vecs, info

    def process_scan(self, a: Any) -> tuple[NDArray[Any], dict[str, Any]]:
        info: dict[str, Any] = {'success': False}

        rhost = self._target_to_ip(a.target)
        sessions = self.msfclient.get_sessions_filtered(ip=rhost)

        if len(sessions) == 0:
            self.logger.warning(f'No available session for action {a}')
            host = Host(a.target, os=dict(), services=dict(), processes=dict(), firewall=None, value=0, discovery_value=0.,
                            compromised=False, reachable=False, discovered=False, access=0)
            host_vec = HostVector.vectorize(host, None).numpy()
            return np.vstack([host_vec, self._get_action_result()]), info

        session_id = int(random.choice(list(sessions)))

        os = self.msfclient.get_os_by_cmd(session_id) or 'linux'
        running_processes = {process: False for process in self.scenario.processes}

        if os == 'windows':
            # The Windscribe VPN client's WindscribeService (CVE-2018-11479) is a
            # long-running LocalSystem service. Unlike a built-in Windows service it
            # only exists when the outdated, vulnerable client is installed, so its
            # mere presence is the per-host "process present" signal
            # (up-windscribe.ps1 installs and registers it, down-windscribe.ps1
            # removes it).
            sc_output = self.msfclient.run_shell_command(session_id, 'sc query WindscribeService', os='windows').lower()
            if ('does not exist' not in sc_output and 'windscribeservice' in sc_output
                    and 'windscribe_windows_system' in running_processes):
                running_processes['windscribe_windows_system'] = True
        else:
            # Apport is not a long-running daemon; when the outdated, vulnerable
            # package is installed its crash handler registers itself in
            # kernel.core_pattern, so we read that as the per-host "process
            # present" signal (up-apport.sh sets it, down-apport.sh clears it).
            core_pattern = self.msfclient.run_shell_command(session_id, 'cat /proc/sys/kernel/core_pattern')
            if 'apport' in core_pattern and 'apport_linux_service' in running_processes:
                running_processes['apport_linux_service'] = True

            if 'exim_linux_service' in running_processes:
                # Prove the CVE build is bound to :25 rather than matching any
                # process named exim: ss works unprivileged and doesn't confuse
                # the vulnerable /opt/exim/bin/exim with a stock exim4 that a
                # future box variant might ship alongside it.
                exim_check = self.msfclient.run_shell_command(
                    session_id,
                    "ss -ltn 2>/dev/null | grep -q ':25 ' && echo EXIM_RUNNING",
                )
                if 'EXIM_RUNNING' in exim_check:
                    running_processes['exim_linux_service'] = True

        self.logger.info(f'Found these processes: {running_processes} ({rhost}).')

        host = Host(a.target, os=dict(), services=dict(), processes=running_processes, firewall=None, value=0, discovery_value=0.,
                        compromised=False, reachable=False, discovered=False, access=0)
        host_vec = HostVector.vectorize(host, None).numpy()

        host_vecs = np.vstack([host_vec, self._get_action_result()])
        info['success'] = True
        return host_vecs, info

    def translate_action(self, a: Any) -> tuple[NDArray[Any], dict[str, Any]]:
        if a.is_exploit():
            return self.exploit(a)

        if a.is_privilege_escalation():
            return self.privesc(a)

        if a.is_service_scan():
            return self.service_scan(a)

        if a.is_os_scan():
            return self.os_scan(a)

        if a.is_subnet_scan():
            return self.subnet_scan(a)

        if a.is_process_scan():
            return self.process_scan(a)

        if a.is_noop():
            host_vecs = np.array([self._get_action_result()])
            return host_vecs, {'success': True}

        raise NotImplementedError(a)

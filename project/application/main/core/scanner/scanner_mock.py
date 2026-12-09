import threading
import requests
import time
import datetime
import json
import logging
import os
import ipaddress
from xml.etree import ElementTree

from main.core.scanner.scanner_abstract import ScannerAbstract
from main.core.risk_assessor import VulnerabilityScanResult

logger = logging.getLogger(__name__)

# File with predefined findings per IP. Can be overridden via env variable.
SCENARIO_FILE = os.environ.get(
    "MOCK_SCANNER_SCENARIOS",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "mock_scenarios.json")
)
# Task ID that triggers a mocked periodic scan over all periodic hosts, e.g.
# GET /hostadmin/scanner/alert/periodic/?task_uuid=periodic
PERIODIC_TASK_ID = "periodic"


class ScannerMock(ScannerAbstract):

    def __init__(
        self,
        username: str,
        password: str,
        scanner_hostname: str = "",
        scanner_port: int = -1
    ) -> None:
        super().__init__(username, password, scanner_hostname, scanner_port)
        self.f_path = "./mock_scanner_data.json"
        if not os.path.exists(self.f_path):
            with open(self.f_path, "x") as f:
                pass
        with open(self.f_path, "r+") as f:
            try:
                data = json.load(f)
            except json.decoder.JSONDecodeError:
                data = []
                json.dump(data, f)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, exc_tb):
        pass

    def create_ordinary_scan(
        self,
        host_ip: str,
        alert_dest_url: str
    ) -> tuple[str, str, str, str]:
        def dummy_task(url, host_ip, target_id, task_id, report_id, alert_id):
            time.sleep(5.0)
            requests.get(
                url=url,
                params={
                    "target_uuid": target_id,
                    "task_uuid": task_id,
                    "report_uuid": report_id,
                    "alert_uuid": alert_id,
                    "host_ip": host_ip
                }
            )

        t = threading.Thread(
            target=dummy_task,
            kwargs={
                "url": "http://localhost:80/hostadmin/scanner/alert/scan/",
                "host_ip": host_ip,
                "target_id": host_ip,
                "task_id": host_ip,
                "report_id": host_ip,
                "alert_id": host_ip
            }
        )
        t.start()

        return (host_ip, host_ip, host_ip, host_ip)

    def create_registration_scan(
        self,
        host_ip: str,
        alert_dest_url: str
    ) -> tuple[str, str, str, str]:
        def dummy_task(url, host_ip, target_id, task_id, report_id, alert_id):
            time.sleep(5.0)
            requests.get(
                url=url,
                params={
                    "target_uuid": target_id,
                    "task_uuid": task_id,
                    "report_uuid": report_id,
                    "alert_uuid": alert_id,
                    "host_ip": host_ip
                }
            )

        t = threading.Thread(
            target=dummy_task,
            kwargs={
                "url": "http://localhost:80/hostadmin/scanner/alert/registration/",  # noqa: E501
                "host_ip": host_ip,
                "target_id": host_ip,
                "task_id": host_ip,
                "report_id": host_ip,
                "alert_id": host_ip
            }
        )
        t.start()

        return (host_ip, host_ip, host_ip, host_ip)

    def create_periodic_scans(
        self,
        task_name: str,
        first_target_ip: str,
        alert_dest_url: str,
        schedule_freq: str
    ) -> None:
        with open(self.f_path, "r") as f:
            data = set(json.load(f))

        data.add(first_target_ip)

        with open(self.f_path, "w") as f:
            json.dump(list(data), f)

    def add_host_to_periodic_scans(
        self,
        host_ip: str,
        alert_dest_url: str
    ) -> bool:
        with open(self.f_path, "r") as f:
            data = set(json.load(f))

        data.add(host_ip)

        with open(self.f_path, "w") as f:
            json.dump(list(data), f)

        return True

    def remove_host_from_periodic_scans(
        self,
        host_ip: str
    ) -> bool:
        with open(self.f_path, "r") as f:
            data = set(json.load(f))

        try:
            data.remove(host_ip)
        except KeyError:
            return True

        with open(self.f_path, "w") as f:
            json.dump(list(data), f)

        return True

    def update_periodic_scan_target(
        self,
        task_uuid: str = ""
    ) -> bool:
        # NOTE: not mocked
        return True

    def clean_up_scan_objects(
        self,
        target_uuid: str,
        task_uuid: str,
        report_uuid: str,
        alert_uuid: str | list[str]
    ):
        # NOTE: not mocked
        pass

    def get_latest_report_uuid(
        self,
        task_uuid: str
    ) -> str | None:
        # hacky: just always use the ipv4 as id for everything
        return task_uuid

    def _load_scenarios(self) -> dict:
        """
        Load predefined findings per IP from the scenario file.
        Returns an empty dict if the file does not exist or is invalid.
        """
        if not os.path.exists(SCENARIO_FILE):
            logger.info("No mock scenario file at %s", SCENARIO_FILE)
            return {}
        try:
            with open(SCENARIO_FILE, "r") as f:
                return json.load(f).get("hosts", {})
        except (json.decoder.JSONDecodeError, AttributeError):
            logger.exception("Invalid mock scenario file %s", SCENARIO_FILE)
            return {}

    @staticmethod
    def _to_result(
        host_ip: str,
        idx: int,
        finding: dict
    ) -> VulnerabilityScanResult:
        """
        Build a VulnerabilityScanResult from one finding of the scenario
        file. Fields mirror what GmpScannerWrapper.extract_report_data()
        reads from a Greenbone report.
        """
        vector = finding.get(
            "cvss_base_vector",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        )
        version = int(finding.get("cvss_version", 3))
        score = finding.get("cvss_base_score")
        if score is None:
            # derive base score from vector so both always match
            from cvss import CVSS2, CVSS3
            score = (CVSS3(vector) if version == 3
                     else CVSS2(vector)).base_score
        name = finding.get("name", "Mock vulnerability")
        detected = datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        return VulnerabilityScanResult(
            uuid=f"mock-{host_ip}-{idx}",
            vulnerability_name=name,
            time_of_detection=detected,
            host_ip=host_ip,
            port=str(finding.get("port", "general")),
            proto=str(finding.get("proto", "tcp")),
            hostname=finding.get("hostname", ""),
            nvt_name=finding.get("nvt_name", name),
            nvt_oid=finding.get("nvt_oid", f"1.3.6.1.4.1.25623.1.0.{900000 + idx}"),
            qod=int(finding.get("qod", 80)),
            cvss_version=version,
            cvss_base_score=float(score),
            cvss_base_vector=vector,
            refs=list(finding.get("refs", [])),
            description=finding.get("description", "Mocked finding."),
            overrides=list(finding.get("overrides", []))
        )

    def extract_report_data(
        self,
        report_uuid: str,
        min_qod: int = 0
    ) -> tuple[str, str, dict]:
        """
        Returns the findings from the scenario file.
        In the mock, report_uuid is the scanned IP. The special ID
        PERIODIC_TASK_ID returns results for all hosts in the periodic scan.
        Every scanned host gets an entry, even without findings, so the
        views still process it (e.g. set it online after registration).
        """
        start_t = str(datetime.datetime(1970, 1, 1, 0, 0, 0))
        end_t = str(datetime.datetime.now())

        if report_uuid == PERIODIC_TASK_ID:
            hosts = sorted(self.get_periodic_scanned_hosts())
        else:
            try:
                ipaddress.IPv4Address(report_uuid)
            except ValueError:
                logger.error("Mock report ID is no IPv4: %s", report_uuid)
                return (None, None, None)
            hosts = [report_uuid]

        scenarios = self._load_scenarios()
        results = {}
        for host_ip in hosts:
            results[host_ip] = []
            for idx, finding in enumerate(scenarios.get(host_ip, [])):
                try:
                    res = self._to_result(host_ip, idx, finding)
                except Exception:
                    logger.exception("Invalid mock finding for %s: %s",
                                     host_ip, finding)
                    continue
                if res.qod >= min_qod:
                    results[host_ip].append(res)
            logger.info("Mock scanner: %d finding(s) for %s",
                        len(results[host_ip]), host_ip)

        return (start_t, end_t, results)

    def get_report_html(
        self,
        report_uuid: str,
        min_qod: int = 0
    ) -> str:
        return "<html><body>Dummy HTML report</body></html>"

    def get_periodic_scanned_hosts(
        self
    ) -> set[str]:
        with open(self.f_path, "r") as f:
            return set(json.load(f))
    
    def get_report_xml(
        self,
        report_uuid: str,
        min_qod: int = 0,
        report_format_id: str = ""
    ):
        # views pass the result to ElementTree.tostring(), so return an
        # Element and not a string
        return ElementTree.fromstring(
            '<report id="' + str(report_uuid) + '">Dummy XML report</report>'
        )

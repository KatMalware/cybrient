class ToolRegistry:
    def __init__(self):
        self._tools = {}

    def register(self, tool):
        self._tools[tool.name] = tool

    def get(self, name):
        return self._tools.get(name)

    def list_tools(self):
        return list(self._tools.keys())

    @classmethod
    def register_all_defaults(cls, scope):
        """Register all tool modules. Each import+init is isolated
        so a single broken dependency never crashes the entire registry."""
        registry = cls()

        # (module_path, class_name) pairs
        TOOL_DEFS = [
            ("tools.http", "HTTPTool"),
            ("tools.analyzer", "AnalyzerTool"),
            ("tools.xss", "XSSTool"),
            ("tools.browser", "BrowserTool"),
            ("recon.crawler", "CrawlerTool"),
            ("tools.validator", "ValidatorTool"),
            ("tools.sqli", "SQLiTool"),
            ("tools.blind_sqli", "BlindSQLiTool"),
            ("tools.nosql", "NoSQLiTool"),
            ("tools.ssrf", "SSRFTool"),
            ("tools.csrf", "CSRFTool"),
            ("tools.idor", "IDORTool"),
            ("tools.cmdi", "CommandInjectionTool"),
            ("tools.ssti", "SSTITool"),
            ("tools.lfi", "LFITool"),
            ("tools.headers", "HeaderSecurityTool"),
            ("tools.auth", "AuthTool"),
            ("tools.http_smuggling", "HTTPSmugglingTool"),
            ("tools.nuclei_runner", "NucleiTool"),
            ("tools.open_redirect", "OpenRedirectTool"),
            ("tools.info_disclosure", "InfoDisclosureTool"),
            ("tools.business_logic", "BusinessLogicTool"),
            ("tools.dom_xss", "DomXSSTool"),
            ("tools.jwt_analyzer", "JWTAnalyzerTool"),
            ("tools.file_upload", "FileUploadTool"),
            ("tools.nikto_scanner", "NiktoTool"),
            ("tools.cve_scanner", "CVEScannerTool"),
            ("tools.vuln_db_scanner", "VulnDBScanTool"),
            ("tools.crlf", "CRLFTool"),
            ("tools.xpath", "XPathTool"),
            ("tools.ldap", "LDAPTool"),
            ("tools.cors", "CORSTool"),
            ("tools.host_header", "HostHeaderTool"),
            ("tools.graphql", "GraphQLTool"),
            ("tools.clickjacking", "ClickjackingTool"),
            ("tools.secrets", "SecretsTool"),
            ("tools.xxe", "XXETool"),
            ("tools.prototype_pollution", "PrototypePollutionTool"),
            ("tools.mass_assignment", "MassAssignmentTool"),
            ("tools.rate_limit", "RateLimitTool"),
            ("tools.deserialization", "DeserializationTool"),
            ("tools.spec_import", "SpecImportTool"),
            ("tools.sast", "SASTTool"),
            ("tools.fingerprint", "FingerprintTool"),
            ("tools.subdomain", "SubdomainTool"),
            ("tools.waf_bypass", "WAFBypassTool"),
            ("tools.ffuf_runner", "FFUFTool"),
            ("tools.bola", "BolaTool"),
            ("tools.workflow_bola", "WorkflowBolaTool"),
        ]

        import importlib

        for mod_path, cls_name in TOOL_DEFS:
            try:
                mod = importlib.import_module(mod_path)
                tool_cls = getattr(mod, cls_name)
                inst = tool_cls(scope)
                registry.register(inst)
            except Exception as exc:
                print(f"[!] Failed to register {cls_name} from {mod_path}: {exc}")

        registered = registry.list_tools()
        expected = len(TOOL_DEFS)
        if len(registered) < expected:
            # Derive expected tool names from TOOL_DEFS so this set
            # never goes stale when new tools are added.
            all_expected = set()
            for mod_path, cls_name in TOOL_DEFS:
                # Instantiate a throwaway to read .name, but that's expensive;
                # instead, just use what we already registered + what failed.
                pass
            all_expected = set(registered)  # what we have
            # The diff (expected - registered count) already tells us something
            # is missing; list what we don't have by name from failed imports.
            missing_count = expected - len(registered)
            print(f"[!] WARNING: Only {len(registered)}/{expected} tools registered. {missing_count} tool(s) failed to import.")
        else:
            print(f"[*] All {len(registered)} tools registered successfully")
        return registry

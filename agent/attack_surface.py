class AttackSurface:

    def __init__(self, target):
        self.target = target

        self.pages = []
        self.endpoints = set()
        self.forms = []
        self.parameters = set()
        self.javascript = set()
        self.api_endpoints = set()

        self.network_requests = []
        self.api_inventory = []
        self.http_observations = []
        self.analysis = []

        # URL -> JavaScript source
        self.javascript_sources = {}

    def update(self, result):

        if not isinstance(result, dict):
            return

        # -------------------------------------------------
        # Basic crawl data
        # -------------------------------------------------

        self.pages.extend(
            result.get("pages", [])
        )

        self.endpoints.update(
            result.get("endpoints", [])
        )

        self.forms.extend(
            result.get("forms", [])
        )

        self.parameters.update(
            result.get("parameters", [])
        )

        self.javascript.update(
            result.get("javascript", [])
        )

        self.api_endpoints.update(
            result.get("api_endpoints", [])
        )

        # -------------------------------------------------
        # Browser / runtime data
        # -------------------------------------------------

        network_requests = result.get(
            "network_requests",
            []
        )

        if network_requests:
            self.network_requests.extend(
                network_requests
            )

        # -------------------------------------------------
        # API inventory
        # -------------------------------------------------

        api_inventory = result.get(
            "api_inventory",
            []
        )

        if api_inventory:
            self.api_inventory.extend(
                api_inventory
            )

        # -------------------------------------------------
        # HTTP observations
        # -------------------------------------------------

        http_observations = result.get(
            "http_observations",
            []
        )

        if http_observations:
            self.http_observations.extend(
                http_observations
            )

        # -------------------------------------------------
        # Static / JS analysis
        # -------------------------------------------------

        analysis = result.get(
            "analysis",
            []
        )

        if analysis:
            self.analysis.extend(
                analysis
            )

        # -------------------------------------------------
        # JavaScript source
        # -------------------------------------------------

        javascript_sources = result.get(
            "javascript_sources",
            {}
        )

        if isinstance(
            javascript_sources,
            dict
        ):

            self.javascript_sources.update(
                javascript_sources
            )

    def summary(self):

        return {
            "target": self.target,

            "pages": self.pages,

            "endpoints": sorted(
                self.endpoints
            ),

            "forms": self.forms,

            "parameters": sorted(
                self.parameters
            ),

            "javascript": sorted(
                self.javascript
            ),

            "javascript_sources": dict(
                self.javascript_sources
            ),

            "api_endpoints": sorted(
                self.api_endpoints
            ),

            "network_requests": self.network_requests,

            "api_inventory": self.api_inventory,

            "http_observations": (
                self.http_observations
            ),

            "analysis": self.analysis,
        }

"""GraphQL endpoint paths and the introspection query."""

ENDPOINTS = [
    "/graphql", "/graphiql", "/api/graphql", "/v1/graphql",
    "/v2/graphql", "/query", "/api/graphiql", "/console",
    "/graphql/console", "/gql",
]

INTROSPECTION_QUERY = "{__schema{queryType{name} types{name kind}}}"

# Evidence that introspection is enabled / GraphQL is present.
SIGNATURES = ["__schema", "queryType", "\"data\"", "GraphQL", "errors"]

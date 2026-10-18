"""
IDOR (Insecure Direct Object Reference) Payload Dataset
For authorized security testing only.
"""

# Sequential ID values to test access control
SEQUENTIAL_IDS = [
    0, 1, 2, 3, 4, 5, 10, 50, 100,
    999, 1000, 9999, -1, -100,
]

# Common IDOR parameter names
PARAMETER_NAMES = [
    "id", "user_id", "userId", "uid", "account_id",
    "accountId", "profile_id", "profileId", "order_id",
    "orderId", "doc_id", "docId", "file_id", "fileId",
    "basket_id", "basketId", "cart_id", "cartId",
    "invoice_id", "invoiceId", "report_id", "msg_id",
]

# Common API path patterns for IDOR testing
API_PATHS = [
    "/api/Users/{id}",
    "/api/Users/{id}/profile",
    "/api/Feedbacks/{id}",
    "/api/BasketItems/{id}",
    "/api/Cards/{id}",
    "/api/Deliverys/{id}",
    "/api/Addresss/{id}",
    "/api/Orders/{id}",
    "/api/Recycles/{id}",
    "/rest/basket/{id}",
    "/rest/order-history/{id}",
    "/api/Complaints/{id}",
    "/api/Quantitys/{id}",
    "/profile/{id}",
    "/user/{id}",
    "/account/{id}",
    "/order/{id}",
    "/invoice/{id}",
    "/download/{id}",
]

# HTTP methods to test for each endpoint
METHODS_TO_TEST = ["GET", "PUT", "DELETE", "PATCH"]

# Horizontal privilege escalation: test with different user IDs
# (current user = 1, try to access user 2's data)
ESCALATION_PAIRS = [
    (1, 2), (1, 3), (2, 1), (1, 0),
    (1, 999), (1, -1),
]

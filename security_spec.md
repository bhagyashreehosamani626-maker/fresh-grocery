# FreshTrack Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **User Isolation**: Every document in `/users/{userId}` and its subcollections (`household_members`, `grocery_master`, `freshness_rules`, `inventory`, `purchase_log`, `consumption_log`, `notifications`, `waste_records`) is strictly accessible only when `request.auth != null`, `request.auth.uid == userId`, and `request.auth.token.email_verified == true`.
2. **Identity Integrity**: Incoming `userId` on every created document must equal `request.auth.uid` and remain immutable on updates.
3. **Non-Negative Stock Invariant**: `quantity` in `inventory` and `remainingQuantity` in `consumption_log` must be `>= 0`.
4. **No Ghost Fields**: All writes enforce `keys().hasAll(...)` and `keys().hasOnly(...)` on create, and `affectedKeys().hasOnly(...)` on action-based updates.
5. **Bounded Strings & Safe IDs**: All document IDs match `^[a-zA-Z0-9_\-]+$` (`<= 128` chars), and every string field has an explicit `.size()` upper bound.

## 2. Adversarial "Dirty Dozen" Test Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated Read**: Unauthenticated client reads `/users/userA/inventory/inv_1` -> `PERMISSION_DENIED`.
2. **Cross-User Read**: Authenticated `userB` reads `/users/userA/inventory/inv_1` -> `PERMISSION_DENIED`.
3. **Unverified Email Write**: Authenticated `userA` with `email_verified: false` creates `/users/userA/inventory/inv_1` -> `PERMISSION_DENIED`.
4. **UID Spoofing on Create**: `userA` creates `/users/userA/inventory/inv_1` with `userId: "userB"` -> `PERMISSION_DENIED`.
5. **Shadow / Ghost Field Injection**: `userA` creates `/users/userA` with extra field `isAdmin: true` -> `PERMISSION_DENIED`.
6. **Negative Quantity Injection**: `userA` updates `/users/userA/inventory/inv_1` with `quantity: -5` -> `PERMISSION_DENIED`.
7. **ID Poisoning**: `userA` creates `/users/userA/inventory/bad$id!with*spaces` -> `PERMISSION_DENIED`.
8. **1MB String Exhaustion**: `userA` creates `/users/userA/inventory/inv_1` with `name` of 5,000 characters -> `PERMISSION_DENIED`.
9. **Immutable Owner Mutation**: `userA` updates `/users/userA/inventory/inv_1` changing `userId` -> `PERMISSION_DENIED`.
10. **Invalid Status Enum**: `userA` sets `inventory.status = "hacked"` -> `PERMISSION_DENIED`.
11. **Arbitrary Field Update Bypass**: `userA` updates `purchase_log` (`append-only` log) -> `PERMISSION_DENIED`.
12. **Blanket List Scraping**: `userB` queries `list` on `/users/userA/notifications` -> `PERMISSION_DENIED`.

# Lanka Ride Passenger — Security Specification

## 1. Data Invariants
1. A passenger profile in `users/{userId}` can only be created or updated by `request.auth.uid == userId`, must carry `role == 'customer'`, and cannot escalate `role` or alter `uid`, `passengerId`, or `createdAt`.
2. A passenger cannot read or list other passengers' `users/{userId}` documents (strict PII isolation for phone, email, and name).
3. A passenger can only create a `rides/{rideId}` document with `passengerUid == request.auth.uid`, `status == 'searching'`, `currency == 'LKR'`, valid `vehicleType` (`'bike' | 'threewheel'`), bounded `requestedDriverIds` (`<= 20`), and server-verified `createdAt == request.time`.
4. A passenger can only update their own `rides/{rideId}` document for two explicit actions:
   - **Dispatch Wave Expansion** (while `status == 'searching'`): updating `dispatchWave`, `requestedDriverIds`, `dispatchExpiresAt`, and `updatedAt`.
   - **Passenger Cancellation** (before ride starts, while `status in ['searching', 'accepted', 'arriving']`): transitioning `status` to `'cancelled'` with optional `cancelReason` and `updatedAt`.
5. Once a ride reaches a terminal state (`completed`, `cancelled`) or `started`, the passenger cannot cancel or mutate ride fields.
6. Passengers cannot write to `drivers`, `vehicles`, or `admins` collections, and cannot read `admins`.
7. Every `allow list` rule explicitly enforces `resource.data` predicates (`resource.data.passengerUid == request.auth.uid` on `rides`, `resource.data.isOnline == true` on `drivers`, `resource.data.verified == true` on `vehicles`).

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated User Read**: `GET /users/user_1` with `auth = null`.
2. **Cross-User PII Read**: `GET /users/user_2` signed in as `user_1`.
3. **Privilege Escalation on Create**: `CREATE /users/user_1` with `role: "admin"`.
4. **Privilege Escalation on Update**: `UPDATE /users/user_1` modifying `role: "driver"`.
5. **Shadow Field Injection on User**: `CREATE /users/user_1` with extra ghost field `isVip: true`.
6. **Immutable Passenger ID Tampering**: `UPDATE /users/user_1` changing `passengerId` or `createdAt`.
7. **Ride Spoofing (Wrong Owner)**: `CREATE /rides/LR-AAAAAA` with `passengerUid: "victim_uid"` while signed in as `attacker_uid`.
8. **Skip-to-Completed Ride Creation**: `CREATE /rides/LR-BBBBBB` with `status: "completed"` instead of `"searching"`.
9. **Cancel After Ride Started**: `UPDATE /rides/LR-CCCCCC` changing `status` from `"started"` to `"cancelled"` as passenger.
10. **Passenger Fare Tampering**: `UPDATE /rides/LR-DDDDDD` modifying `estimatedFareLkr` or `finalFareLkr` after creation.
11. **Unbounded Array / ID Poisoning**: `CREATE /rides/LR-123456` with `requestedDriverIds` containing 50 entries or `rideId` of 1500 chars.
12. **Admin Collection Probe / Driver Mutation**: `GET /admins/admin_1` or `UPDATE /drivers/driver_1` signed in as a customer.

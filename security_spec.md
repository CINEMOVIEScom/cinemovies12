# Cinemovies Firestore Security Specification

## 1. Data Invariants
1. **Owner Isolation**: Every movie document lives at `/users/{userId}/movies/{movieId}` and requires `request.auth != null`, `request.auth.token.email_verified == true`, `request.auth.uid == userId`, and `incoming().ownerId == request.auth.uid`.
2. **Strict Schema**: All 25 fields declared in `firebase-blueprint.json` are explicitly required on `create` with no unknown/shadow fields allowed (`hasAll` + `hasOnly`).
3. **Safe Cloud URLs**: `videoUrl`, `posterUrl`, and `backdropUrl` must be empty string `""` or match `^https?://.+$` and remain `<= 1000` characters, blocking `javascript:` and `data:` injection URIs.
4. **Immutability**: `ownerId` and `createdAt` can never be changed on `update`.
5. **Temporal Integrity**: `createdAt == request.time` on `create` and `updatedAt == request.time` on both `create` and `update`.
6. **Bounded Arrays**: `cast` is strictly bounded to `<= 10` elements and validates `cast[0] is string && cast[0].size() <= 80` when non-empty.
7. **ID Hardening**: `userId` and `movieId` path variables must match `^[a-zA-Z0-9_\-]+$` with length `1..128` on single-document operations (`get`, `create`, `update`, `delete`).

## 2. Dirty Dozen Attack Payloads (All Must Return `PERMISSION_DENIED`)
1. **Cross-user write**: Authenticated as `userA`, attempt `create` under `/users/userB/movies/m1`.
2. **Identity spoofing**: Authenticated as `userA`, set `ownerId: "userB"` under `/users/userA/movies/m1`.
3. **Unverified email**: Authenticated with `email_verified: false`, attempt any read or write.
4. **Shadow/ghost field on create**: Include `"isAdmin": true` in a movie create payload.
5. **Shadow/ghost field on update**: Include `"extra": "hack"` alongside `inWatchlist`.
6. **XSS URL injection**: Set `videoUrl: "javascript:alert(1)"` or `posterUrl: "data:text/html,<script>"`.
7. **Overlong string DoS**: Submit a `synopsis` with 5000 characters or `title` with 300 characters.
8. **Unbounded cast array**: Submit `cast` with 25 names or `cast: [123]`.
9. **Spoofed timestamp**: Set `createdAt` or `updatedAt` to a client timestamp instead of `request.time`.
10. **Immutable field tampering**: Attempt `update` modifying `createdAt` or `ownerId`.
11. **Out-of-range rating / year**: Set `userRating: 9`, `rating: 42`, or `year: 9999`.
12. **Poisoned document ID**: Attempt `create` at `/users/userA/movies/bad$id/with..chars`.

## 3. Verification Checklist
- `match /{document=**} { allow read, write: if false; }` default deny safety net is present first.
- `isValidMovie(incoming())` wraps both `create` and `update`.
- `allow list` enforces `isOwner(userId) && resource.data.ownerId == request.auth.uid`.
- No `request.resource` / `incoming()` used inside `allow read` or `allow delete`.
- ESLint `@firebase/eslint-plugin-security-rules` passes with zero errors.

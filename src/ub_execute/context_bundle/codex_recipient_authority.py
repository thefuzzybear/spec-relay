"""Host-owned recipient bindings for Codex context delivery.

The containing host must isolate this object, its signer, and its channels from
agents. Registration and revocation are host-only operations. This object is
not an MCP endpoint, a workspace lease, or proof of process isolation.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import base64
import binascii
import math
import threading
import time

from .codex_delivery_observer import CodexDeliveryObserver, _validate_page
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes


_DELIVERY_SET_MAX_MEMBERS = 2048  # 1024 context pages plus 1024 required source deliveries.
_DELIVERY_SET_FIELDS = frozenset({"version", "witness_id", "identity", "thread_id",
                                 "issued_at", "expires_at", "signature"})
_DELIVERY_SET_DOMAIN = b"spec-relay/host-delivery-witness/v2\0"


@dataclass(frozen=True)
class _Binding:
    identity: dict
    identity_sha256: str
    thread_id: str
    channel: object
    generation: int


class _RecipientLease:
    def __init__(self, owner, binding, dependency, guarantee):
        self._owner, self._binding, self._dependency = owner, binding, dependency
        self.identity_sha256, self.thread_id = binding.identity_sha256, binding.thread_id
        self.guarantee, self._held = guarantee, True
        self._thread_id = threading.get_ident()
        self._registered_witnesses = set()

    def current(self):
        return (self._held and threading.get_ident() == self._thread_id
                and self._owner._bindings.get(self.identity_sha256) is self._binding
                and self._dependency.current() is True
                and self._binding.channel.thread_is_current(self.thread_id) is True)

    def record_witness(self, witness_id):
        if (self.guarantee != "through_signature" or self.current() is not True
                or not isinstance(witness_id, str) or not witness_id.strip() or len(witness_id) > 256
                or witness_id in self._owner._witnesses
                or len(self._owner._witnesses) >= self._owner._max_witnesses
                or len(self._owner._witnesses_by_generation.get(self._binding.generation, ()))
                    >= self._owner._max_witnesses_per_binding):
            raise AuthorityError("The host cannot retain this delivery witness.")
        try:
            self._registered_witnesses.add(witness_id)
            self._owner._witnesses[witness_id] = self._binding
            self._owner._witnesses_by_generation.setdefault(self._binding.generation, set()).add(witness_id)
        except BaseException:
            self._discard_witness(witness_id)
            raise

    def discard_witness(self, witness_id):
        if not self._held or threading.get_ident() != self._thread_id:
            raise AuthorityError("The host recipient lease is no longer held.")
        self._discard_witness(witness_id)

    def _discard_witness(self, witness_id):
        if witness_id in self._registered_witnesses:
            self._registered_witnesses.remove(witness_id)
            self._owner._witnesses.pop(witness_id, None)
            group = self._owner._witnesses_by_generation.get(self._binding.generation)
            if group is not None:
                group.discard(witness_id)
                if not group:
                    del self._owner._witnesses_by_generation[self._binding.generation]


class _RecipientDeliverySetLease:
    """Hold one atomic set of recipient bindings and their dependencies."""

    guarantee = "through_operation"

    def __init__(self, owner, members, dependencies, thread_id, channel):
        self._owner, self._members, self._dependencies = owner, tuple(members), tuple(dependencies)
        self.thread_id, self._channel = thread_id, channel
        self._held = True
        self._thread_id = threading.get_ident()

    def current(self):
        if not self._held or threading.get_ident() != self._thread_id:
            return False
        now = self._owner._clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            return False
        if any(dependency.current() is not True for dependency in self._dependencies):
            return False
        if self._channel.thread_is_current(self.thread_id) is not True:
            return False
        for binding, witness_id, issued_at, expires_at in self._members:
            if (self._owner._bindings.get(binding.identity_sha256) is not binding
                    or self._owner._witnesses.get(witness_id) is not binding
                    or now < issued_at or now >= expires_at):
                return False
        return True

    def includes(self, identity_sha256, thread_id, witness_id=None):
        return any(binding.identity_sha256 == identity_sha256
                   and self.thread_id == thread_id
                   and (witness_id is None or retained_witness == witness_id)
                   for binding, retained_witness, _issued_at, _expires_at in self._members)


class CodexRecipientAuthority:
    """Serialize host recipient changes against witness and evidence leases.

    ``dependency_authority.admit_binding`` must fence current planning, source,
    run, principal and policy authority through the returned context manager.
    Its lease must bind the requested digest and thread, use guarantee
    ``through_operation``, and expose ``current()``. The host must route every
    channel close or reassignment through this authority while it owns a bound
    channel. Closure, revocation, or a process crash invalidates readiness,
    including historical witness verification. A new recipient must receive
    the page again. Bindings are not automatically recovered.
    Binding tombstones persist for this authority's lifetime and have a hard
    limit. Once it is reached, stop its channels and create a new authority;
    pages for the new authority require fresh delivery and witnesses.

    Lock order is recipient authority, then dependency authority, then channel.
    The dependency authority must not call back into recipient mutation while
    it holds its own lock. All host components must use this order.
    """

    def __init__(self, dependency_authority, signer, *, max_bindings=65536, max_witnesses=65536,
                 max_witnesses_per_binding=1024, max_delivery_age_seconds=300, clock=time.time):
        if (not callable(getattr(dependency_authority, "admit_binding", None))
                or not callable(getattr(signer, "sign", None)) or not callable(getattr(signer, "verify", None))
                or type(max_bindings) is not int or not 1 <= max_bindings <= 1000000
                or type(max_witnesses) is not int or not 1 <= max_witnesses <= 1000000
                or type(max_witnesses_per_binding) is not int or not 1 <= max_witnesses_per_binding <= 65536
                or type(max_delivery_age_seconds) not in (int, float) or not math.isfinite(max_delivery_age_seconds)
                or not 1 <= max_delivery_age_seconds <= 31 * 24 * 60 * 60 or not callable(clock)):
            raise ValidationError("Recipient authority needs host dependency admission and a signer.")
        self._authority, self._signer = dependency_authority, signer
        self._max_bindings, self._max_witnesses_per_binding = max_bindings, max_witnesses_per_binding
        self._max_witnesses = max_witnesses
        self._max_delivery_age_seconds, self._clock = max_delivery_age_seconds, clock
        self._bindings, self._retired, self._closing, self._active, self._witnesses = {}, set(), {}, {}, {}
        self._witnesses_by_generation = {}
        self._generation = 0
        self._lock = threading.RLock()
        self._thread = threading.local()

    def bind(self, identity, content, channel, thread_id):
        """Bind one approved page to a current host-owned Codex thread."""
        identity, content = json_value(identity), json_value(content)
        _validate_page(identity, content)
        return self._bind_validated(identity, channel, thread_id)

    def bind_source(self, identity, raw, channel, thread_id):
        """Bind one exact source artifact to the host-owned recipient."""
        from .codex_source_payload import source_content, validate_source_payload
        identity = json_value(identity)
        validate_source_payload(identity, source_content(raw))
        if not callable(getattr(channel, "inject_source_for_thread", None)):
            raise ValidationError("The host channel does not support source delivery.")
        return self._bind_validated(identity, channel, thread_id)

    def _bind_validated(self, identity, channel, thread_id):
        if (not isinstance(thread_id, str) or not thread_id.strip() or len(thread_id) > 256
                or not callable(getattr(channel, "thread_is_current", None))
                or not callable(getattr(channel, "inject_context_for_thread", None))):
            raise ValidationError("Recipient binding needs a live host-owned Codex channel.")
        digest = sha256_bytes(canonical_json(identity))
        with self._lock:
            self._require_no_current_lease()
            return self._bind_locked(identity, digest, channel, thread_id)

    def _bind_locked(self, identity, digest, channel, thread_id):
        created = None
        try:
            with self._authority.admit_binding(json_value(identity), thread_id) as dependency:
                self._check_dependency(dependency, digest, thread_id)
                if channel.thread_is_current(thread_id) is not True:
                    raise AuthorityError("The host channel does not own the recipient thread.")
                old = self._bindings.get(digest)
                if old is not None:
                    if old.thread_id != thread_id or old.channel is not channel:
                        raise AuthorityError("The page is already bound to another recipient thread.")
                    return
                if (digest, thread_id) in self._retired:
                    raise AuthorityError("A retired recipient binding cannot be reused.")
                if len(self._bindings) + len(self._retired) >= self._max_bindings:
                    raise AuthorityError("The host recipient authority reached its binding limit.")
                self._generation += 1
                created = _Binding(identity, digest, thread_id, channel, self._generation)
                self._bindings[digest] = created
            if created is None or self._bindings.get(digest) is not created:
                raise AuthorityError("The host recipient binding was not established.")
        except BaseException:
            if created is not None and self._bindings.get(digest) is created:
                del self._bindings[digest]
            raise

    def revoke(self, identity_sha256):
        """Retire a binding after any active recipient operation finishes."""
        with self._lock:
            self._require_no_current_lease()
            if self._active.get(identity_sha256, 0):
                raise AuthorityError("An active recipient lease prevents revocation.")
            binding = self._bindings.pop(identity_sha256, None)
            if binding is None:
                raise AuthorityError("The host recipient binding is unavailable.")
            self._retired.add((identity_sha256, binding.thread_id))
            self._retire_witnesses(binding)

    def close_channel(self, identity_sha256):
        """Retire this channel's bindings before closing the host process."""
        with self._lock:
            self._require_no_current_lease()
            binding = self._bindings.get(identity_sha256) or self._closing.get(identity_sha256)
            if binding is None:
                raise AuthorityError("The host recipient binding is unavailable.")
            if any(self._active.get(digest, 0) for digest, item in self._bindings.items()
                   if item.channel is binding.channel):
                raise AuthorityError("An active recipient lease prevents channel closure.")
            for digest, item in tuple(self._bindings.items()):
                if item.channel is binding.channel:
                    self._retired.add((digest, item.thread_id))
                    self._retire_witnesses(item)
                    self._closing[digest] = item
                    del self._bindings[digest]
            binding.channel.close()
            for digest, item in tuple(self._closing.items()):
                if item.channel is binding.channel:
                    del self._closing[digest]

    def observer(self, identity_sha256, *, lifetime_seconds=None, clock=None):
        """Create an observer for the exact channel selected by the host."""
        with self._lock:
            binding = self._bindings.get(identity_sha256)
            if binding is None or binding.channel.thread_is_current(binding.thread_id) is not True:
                raise AuthorityError("The host recipient binding is unavailable.")
            if lifetime_seconds is None:
                lifetime_seconds = min(300, self._max_delivery_age_seconds)
            kwargs = {"clock": self._clock if clock is None else clock}
            return CodexDeliveryObserver(binding.channel, self, self._signer,
                                         lifetime_seconds=lifetime_seconds, **kwargs)

    @contextmanager
    def admit_delivery(self, identity_sha256):
        with self._lease(identity_sha256, None, "through_signature") as lease:
            yield lease

    @contextmanager
    def admit_delivery_verification(self, identity_sha256, thread_id):
        with self._lease(identity_sha256, thread_id, "through_commit") as lease:
            yield lease

    @contextmanager
    def admit_delivery_set(self, members):
        """Hold an exact set of current v2 witnesses for one task and thread.

        Each member is ``{"identity": ..., "witness": ...}``. All members
        must bind the same run, task, packet, principal, issuer, and live
        channel thread. The authority holds one dependency lease per member.
        This is host-only and does not admit worker launch or task dispatch.
        """
        normalized = _normalize_delivery_set(members, self._clock, self._max_delivery_age_seconds,
                                             min(self._max_witnesses, _DELIVERY_SET_MAX_MEMBERS),
                                             self._signer)
        with self._lock:
            self._require_no_current_lease()
            bindings = []
            channel = None
            thread_id = normalized[0][1]["thread_id"]
            for identity, witness, witness_id, expires_at, digest in normalized:
                binding = self._bindings.get(digest)
                if (binding is None or binding.identity != identity or binding.thread_id != thread_id
                        or self._witnesses.get(witness_id) is not binding):
                    raise AuthorityError("The delivery set contains a missing, revoked, or mismatched witness.")
                if channel is None:
                    channel = binding.channel
                elif binding.channel is not channel:
                    raise AuthorityError("The delivery set spans more than one host channel.")
                bindings.append((binding, witness_id, witness["issued_at"], expires_at))
            if channel is None or channel.thread_is_current(thread_id) is not True:
                raise AuthorityError("The delivery set does not bind one current host thread.")

            # Keep the authority lock while independently acquiring each
            # dependency lease. This blocks rebind, revoke, and channel close
            # until every lease has been released.
            from contextlib import ExitStack
            with ExitStack() as stack:
                dependencies = []
                for binding, _witness_id, _issued_at, _expires_at in bindings:
                    dependency = stack.enter_context(self._authority.admit_binding(
                        json_value(binding.identity), binding.thread_id))
                    self._check_dependency(dependency, binding.identity_sha256, binding.thread_id)
                    dependencies.append(dependency)
                lease = _RecipientDeliverySetLease(self, bindings, dependencies, thread_id, channel)
                if lease.current() is not True:
                    lease._held = False
                    raise AuthorityError("The host delivery-set dependencies changed during admission.")
                prior = getattr(self._thread, "lease", None)
                self._thread.lease = lease
                for binding, _witness_id, _issued_at, _expires_at in bindings:
                    self._active[binding.identity_sha256] = self._active.get(binding.identity_sha256, 0) + 1
                try:
                    yield lease
                    if lease.current() is not True:
                        raise AuthorityError("The host delivery-set dependencies changed during the operation.")
                finally:
                    lease._held = False
                    self._thread.lease = prior
                    for binding, _witness_id, _issued_at, _expires_at in bindings:
                        remaining = self._active[binding.identity_sha256] - 1
                        if remaining:
                            self._active[binding.identity_sha256] = remaining
                        else:
                            del self._active[binding.identity_sha256]

    def verify_delivery_recipient(self, identity, thread_id, *, historical):
        if type(historical) is not bool:
            raise ValidationError("Recipient verification needs an exact history mode.")
        digest = sha256_bytes(canonical_json(json_value(identity)))
        existing = getattr(self._thread, "lease", None)
        if isinstance(existing, _RecipientDeliverySetLease):
            return existing.current() is True and existing.includes(digest, thread_id)
        if existing is not None and existing.identity_sha256 == digest and existing.thread_id == thread_id:
            return existing.current() is True
        try:
            with self._lease(digest, thread_id, "through_operation") as lease:
                return lease.current() is True
        except AuthorityError:
            return False

    def verify_delivery_witness(self, identity, thread_id, witness_id, *, historical):
        if type(historical) is not bool:
            raise ValidationError("Recipient verification needs an exact history mode.")
        digest = sha256_bytes(canonical_json(json_value(identity)))
        existing = getattr(self._thread, "lease", None)
        if isinstance(existing, _RecipientDeliverySetLease):
            binding = next((binding for binding, retained, _issued, _expires in existing._members
                            if retained == witness_id), None)
            return (existing.current() is True and existing.includes(digest, thread_id, witness_id)
                    and binding is not None and self._witnesses.get(witness_id) is binding)
        if existing is not None and existing.identity_sha256 == digest and existing.thread_id == thread_id:
            return existing.current() is True and self._witnesses.get(witness_id) is existing._binding
        try:
            with self._lease(digest, thread_id, "through_operation") as lease:
                return lease.current() is True and self._witnesses.get(witness_id) is lease._binding
        except AuthorityError:
            return False

    @contextmanager
    def _lease(self, identity_sha256, thread_id, guarantee):
        with self._lock:
            self._require_no_current_lease()
            binding = self._bindings.get(identity_sha256)
            if binding is None or thread_id is not None and binding.thread_id != thread_id:
                raise AuthorityError("The host recipient binding is unavailable.")
            if (guarantee == "through_signature"
                    and (len(self._witnesses) >= self._max_witnesses
                         or len(self._witnesses_by_generation.get(binding.generation, ()))
                         >= self._max_witnesses_per_binding)):
                raise AuthorityError("The host recipient binding reached its delivery limit.")
            lease = None
            try:
                with self._authority.admit_binding(json_value(binding.identity), binding.thread_id) as dependency:
                    self._check_dependency(dependency, identity_sha256, binding.thread_id)
                    lease = _RecipientLease(self, binding, dependency, guarantee)
                    prior = getattr(self._thread, "lease", None)
                    active = False
                    try:
                        if lease.current() is not True:
                            raise AuthorityError("The host recipient binding is no longer current.")
                        self._active[identity_sha256] = self._active.get(identity_sha256, 0) + 1
                        active = True
                        self._thread.lease = lease
                        yield lease
                    finally:
                        lease._held = False
                        self._thread.lease = prior
                        if active:
                            self._active[identity_sha256] -= 1
                            if not self._active[identity_sha256]:
                                del self._active[identity_sha256]
            except BaseException:
                if lease is not None:
                    for witness_id in tuple(lease._registered_witnesses):
                        lease._discard_witness(witness_id)
                raise

    def _require_no_current_lease(self):
        if getattr(self._thread, "lease", None) is not None:
            raise AuthorityError("Recipient operations cannot nest or mutate an active lease.")

    def _retire_witnesses(self, binding):
        for witness_id in self._witnesses_by_generation.pop(binding.generation, ()):
            del self._witnesses[witness_id]

    @staticmethod
    def _check_dependency(dependency, identity_sha256, thread_id):
        if (getattr(dependency, "guarantee", None) != "through_operation"
                or getattr(dependency, "identity_sha256", None) != identity_sha256
                or getattr(dependency, "thread_id", None) != thread_id
                or not callable(getattr(dependency, "current", None)) or dependency.current() is not True):
            raise AuthorityError("The host did not fence the recipient dependencies.")


def _normalize_delivery_set(members, clock, max_age_seconds, max_members, signer):
    if (not isinstance(members, (list, tuple)) or not members
            or len(members) > max_members):
        raise ValidationError("The recipient delivery set is empty or exceeds the host witness limit.")
    now = clock()
    if type(now) not in (int, float) or not math.isfinite(now):
        raise AuthorityError("The host delivery-set clock is invalid.")
    common = None
    identities, witnesses, normalized = set(), set(), []
    common_fields = ("run_id", "task_id", "packet_sha256", "principal_id", "issuer",
                     "stream", "revision_sha256", "page_bytes")
    for member in members:
        if not isinstance(member, dict) or set(member) != {"identity", "witness"}:
            raise ValidationError("Each delivery-set member needs one identity and one signed witness.")
        identity = json_value(member["identity"])
        witness = json_value(member["witness"])
        if not isinstance(identity, dict) or not isinstance(witness, dict) or set(witness) != _DELIVERY_SET_FIELDS:
            raise ValidationError("The delivery set contains an invalid identity or witness schema.")
        if (type(witness["version"]) is not int or witness["version"] != 2
                or not isinstance(witness["witness_id"], str) or not witness["witness_id"].strip()
                or len(witness["witness_id"]) > 256
                or not isinstance(witness["thread_id"], str) or not witness["thread_id"].strip()
                or len(witness["thread_id"]) > 256
                or witness["identity"] != identity):
            raise AuthorityError("The delivery witness does not bind its exact recipient identity and thread.")
        for field in common_fields:
            value = identity.get(field)
            if field == "page_bytes":
                valid = type(value) is int and 1024 <= value <= 65536
            elif field in {"packet_sha256", "revision_sha256"}:
                valid = (isinstance(value, str) and len(value) == 64
                         and all(char in "0123456789abcdef" for char in value))
            else:
                valid = isinstance(value, str) and bool(value.strip()) and len(value) <= 256
            if not valid:
                raise ValidationError("Delivery-set identities need the same bounded task and packet fields.")
        identity_common = tuple(identity[field] for field in common_fields)
        member_common = (*identity_common, witness["thread_id"])
        if common is None:
            common = member_common
        elif member_common != common:
            raise AuthorityError("Delivery-set members must bind one run, task, packet, principal, and thread.")

        issued, expires = witness["issued_at"], witness["expires_at"]
        if (any(type(value) not in (int, float) or not math.isfinite(value)
                for value in (issued, expires))
                or issued > now or expires <= now or expires <= issued
                or expires - issued > max_age_seconds):
            raise AuthorityError("A delivery-set witness is expired or outside the host lifetime policy.")
        try:
            signature = base64.b64decode(witness["signature"], validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise AuthorityError("A delivery-set witness signature is invalid.") from exc
        claims = {key: witness[key] for key in _DELIVERY_SET_FIELDS if key != "signature"}
        if (len(signature) != 64
                or signer.verify(_DELIVERY_SET_DOMAIN + canonical_json(claims), signature) is not True):
            raise AuthorityError("A delivery-set witness signature is invalid.")
        digest = sha256_bytes(canonical_json(identity))
        witness_id = witness["witness_id"]
        if digest in identities or witness_id in witnesses:
            raise AuthorityError("The delivery set cannot repeat an identity or witness.")
        identities.add(digest)
        witnesses.add(witness_id)
        normalized.append((identity, witness, witness_id, expires, digest))
    return tuple(normalized)

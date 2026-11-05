#!/usr/bin/env bash
# ============================================================================
#  Collect_Boot_Chain.sh
# ============================================================================
#
#  Collects the four boot-chain binaries of the RUNNING machine into:
#
#      Linux Boot Chain/
#          No Symbols/
#              shimx64.efi            (the shim the firmware actually launched)
#              grubx64.efi            (the GRUB that shim chain-loaded)
#              vmlinuz-<ver>          (the compressed kernel that booted)
#              vmlinux-<ver>          (the decompressed ELF, via extract-vmlinux)
#          No Symbols/PROVENANCE.txt  (where each file came from, and the proof that this is the kernel/shim/grub that actually booted - not just one of several installed)
#
#  "No Symbols" are the stripped, as-shipped binaries that boot the machine - the exact images you reverse. (A sibling "With Symbols" folder could later hold the dbgsym reference build; this script only collects the real ones.)
#
#  WHY IT IS TRUSTWORTHY
#    - shim/grub: resolved from `efibootmgr` BootCurrent -> the loader path the firmware booted this session, not a guess. The ESP itself is resolved from the PARTUUID in that same boot entry. GRUB is taken from the same ESP directory shim chain-loads it from.
#    - kernel: `uname -r` is the running kernel by definition; cross-checked against BOOT_IMAGE in /proc/cmdline and against every kernel installed in /boot, with the booted one marked. All of this is written to PROVENANCE.
#
#  USAGE
#    sudo ./Collect_Boot_Chain.sh [output_base_dir] [--serve [port]]
#    (output_base_dir defaults to the current directory; default port 8000)
#    --serve starts a Python HTTP server on the collected folder so the files can be pulled off the machine; without it, the ready-to-paste command is just printed at the end.
#
#  Needs root (ESP mount + /boot reads). The ESP is mounted read-only if it is not already mounted. Output ownership is handed back to the invoking user when run under sudo. Pure shell + binutils-less; the only external step is extract-vmlinux (auto-located or fetched).
# ============================================================================

set -uo pipefail

# Constants
ESP_GUID="c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
ESP_TMP_MOUNT="/mnt/boot_chain_esp"
EXTRACT_VMLINUX_URL="https://raw.githubusercontent.com/torvalds/linux/master/scripts/extract-vmlinux"
OUT_ROOT_NAME="Linux Boot Chain"
OUT_SUB_NAME="No Symbols"

# Logging
c_g=$'\e[32m'; c_b=$'\e[34m'; c_y=$'\e[33m'; c_r=$'\e[31m'; c_0=$'\e[0m'
info() { printf '%s[*]%s %s\n' "$c_b" "$c_0" "$*"; }
ok()   { printf '%s[+]%s %s\n' "$c_g" "$c_0" "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_y" "$c_0" "$*"; }
err()  { printf '%s[x]%s %s\n' "$c_r" "$c_0" "$*" >&2; }

# Provenance accumulator
PROV=""
prov() { PROV+="$*"$'\n'; }

# Root check
if [[ $EUID -ne 0 ]]; then
	err "this script needs root (ESP mount + /boot reads). Re-run with sudo."
	exit 1
fi

# Arguments
OUT_BASE="$PWD"; SERVE=0; SERVE_PORT="8000"
_prev=""
for a in "$@"; do
	case "$a" in
		--serve) SERVE=1 ;;
		*) if [[ "$_prev" == "--serve" ]]; then SERVE_PORT="$a"; else OUT_BASE="$a"; fi ;;
	esac
	_prev="$a"
done

# Output layout
OUT_ROOT="$OUT_BASE/$OUT_ROOT_NAME"
OUT_DIR="$OUT_ROOT/$OUT_SUB_NAME"
mkdir -p "$OUT_DIR"
ok "output folder: $OUT_DIR"

KVER="$(uname -r)"

# ESP state (also used by the cleanup trap)
ESP=""; ESP_DEV=""; ESP_HOW=""; MOUNTED=0

# Unmount the ESP if we mounted it, even on an unexpected exit.
cleanup() {
	if [[ "$MOUNTED" -eq 1 && -n "$ESP" ]]; then
		umount "$ESP" 2>/dev/null && info "ESP unmounted from $ESP"
		rmdir "$ESP" 2>/dev/null
		MOUNTED=0
	fi
}
trap cleanup EXIT

# Helpers

# Copy a file into OUT_DIR and record its provenance (source, size, sha256).
# Args: <label> <source_path> <dest_basename> <reason>
copy_with_prov() {
	local label="$1" src="$2" dst_name="$3" reason="$4"
	local dst="$OUT_DIR/$dst_name"
	if [[ -z "$src" || ! -f "$src" ]]; then
		warn "$label: source not found (${src:-no path resolved})"
		prov "[$label]  NOT COLLECTED"
		prov "    reason : source not found (${src:-no path resolved})"
		prov ""
		return 1
	fi
	cp -f "$src" "$dst"
	local size sha
	size="$(stat -c %s "$dst" 2>/dev/null || echo '?')"
	sha="$(sha256sum "$dst" 2>/dev/null | awk '{print $1}')"
	ok "$label: $src -> $OUT_SUB_NAME/$dst_name  (${size} bytes)"
	prov "[$label]  $dst_name"
	prov "    source : $src"
	prov "    size   : ${size} bytes"
	prov "    sha256 : ${sha}"
	prov "    why    : $reason"
	prov ""
	return 0
}

# Locate extract-vmlinux: kernel headers, PATH, or fetch as a last resort.
find_extract_vmlinux() {
	local tmp="$1" c
	for c in \
		"/usr/src/linux-headers-$KVER/scripts/extract-vmlinux" \
		"/lib/modules/$KVER/build/scripts/extract-vmlinux" \
		"$(command -v extract-vmlinux 2>/dev/null)"
	do
		if [[ -n "$c" && -f "$c" ]]; then echo "$c"; return 0; fi
	done
	info "extract-vmlinux not found locally; fetching ..." >&2
	if command -v wget >/dev/null 2>&1 && wget -q "$EXTRACT_VMLINUX_URL" -O "$tmp" && [[ -s "$tmp" ]]; then
		chmod +x "$tmp"; echo "$tmp"; return 0
	fi
	if command -v curl >/dev/null 2>&1 && curl -fsSL "$EXTRACT_VMLINUX_URL" -o "$tmp" && [[ -s "$tmp" ]]; then
		chmod +x "$tmp"; echo "$tmp"; return 0
	fi
	return 1
}

# Resolve a FAT/efibootmgr path like '\EFI\ubuntu\shimx64.efi' to a real file under the (case-insensitive) ESP mountpoint. Echoes the real path or nothing.
resolve_esp_path() {
	local esp="$1" winpath="$2" rel
	rel="${winpath//\\//}"          # backslashes -> slashes
	rel="${rel#/}"                  # strip leading slash
	if [[ -f "$esp/$rel" ]]; then
		echo "$esp/$rel"; return 0
	fi
	# FAT is case-insensitive; the firmware entry may differ in case from disk.
	local hit
	hit="$(find "$esp" -ipath "$esp/$rel" -type f 2>/dev/null | head -n1)"
	[[ -n "$hit" ]] && { echo "$hit"; return 0; }
	return 1
}

# ============================================================================
#  0. System context
# ============================================================================
HOSTN="$(hostname 2>/dev/null || echo '?')"
OSPRETTY="$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
OSID="$(. /etc/os-release 2>/dev/null; echo "${ID:-}")"

prov "============================================================================"
prov " Linux Boot Chain - collection provenance"
prov "============================================================================"
prov "generated : $(date -u +%Y-%m-%dT%H:%M:%SZ) (UTC)"
prov "host      : $HOSTN"
prov "distro    : $OSPRETTY"
prov "uname -a  : $(uname -a)"
prov ""

# ============================================================================
#  1. Validate WHICH kernel is booting
# ============================================================================
info "running kernel (uname -r): $KVER"

# The file the bootloader actually loaded, as recorded by the kernel itself.
BOOT_IMAGE="$(sed -n 's/.*BOOT_IMAGE=\([^ ]*\).*/\1/p' /proc/cmdline 2>/dev/null)"

prov "----------------------------------------------------------------------------"
prov " KERNEL - which one is actually booting"
prov "----------------------------------------------------------------------------"
prov "running kernel (uname -r) : $KVER"
prov "    -> 'uname -r' is the kernel currently executing, so vmlinuz-$KVER is, by definition, the image that booted this session."
prov "/proc/cmdline             : $(cat /proc/cmdline 2>/dev/null)"
if [[ -n "$BOOT_IMAGE" ]]; then
	prov "BOOT_IMAGE (bootloader)   : $BOOT_IMAGE"
	if [[ "$BOOT_IMAGE" == *"$KVER"* ]]; then
		prov "    -> this is the exact on-disk path the bootloader loaded; its version matches uname -r, confirming the running kernel."
	else
		prov "    -> WARNING: BOOT_IMAGE does not contain uname -r ($KVER); check for symlinks (e.g. /boot/vmlinuz)."
		warn "BOOT_IMAGE ($BOOT_IMAGE) does not contain $KVER"
	fi
else
	prov "BOOT_IMAGE (bootloader)   : (not present in /proc/cmdline)"
fi
prov ""
prov "all kernels installed in /boot (booted one marked '<== BOOTED'):"
shopt -s nullglob
for vz in /boot/vmlinuz-*; do
	ver="${vz##*/vmlinuz-}"
	if [[ "$ver" == "$KVER" ]]; then
		prov "    $vz   <== BOOTED (matches uname -r)"
		info "    $(basename "$vz")  <== running / booted"
	else
		prov "    $vz"
		info "    $(basename "$vz")"
	fi
done
shopt -u nullglob
prov ""

VMLINUZ_SRC="/boot/vmlinuz-$KVER"
[[ -f "$VMLINUZ_SRC" ]] || warn "expected $VMLINUZ_SRC not found"

# ============================================================================
#  2. UEFI sanity + active boot entry (efibootmgr BootCurrent)
# ============================================================================
SHIM_SRC=""; GRUB_SRC=""; SHIM_REASON=""; GRUB_REASON=""
BOOTCUR=""; BOOTENTRY=""; LOADER_WIN=""; ESP_PARTUUID=""
UEFI=0

prov "----------------------------------------------------------------------------"
prov " FIRMWARE / SHIM / GRUB - which ones actually boot"
prov "----------------------------------------------------------------------------"

if [[ -d /sys/firmware/efi ]]; then
	UEFI=1
	info "firmware mode: UEFI"
	prov "firmware mode          : UEFI"
	# efibootmgr needs efivarfs; some minimal setups don't mount it.
	if ! mountpoint -q /sys/firmware/efi/efivars 2>/dev/null; then
		mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null \
			&& info "efivarfs mounted"
	fi
else
	err "system booted in legacy BIOS/CSM mode (/sys/firmware/efi missing)"
	err "there is no UEFI boot chain to collect; enable EFI firmware and boot in UEFI mode"
	prov "firmware mode          : legacy BIOS/CSM - no UEFI boot chain"
fi

if (( UEFI )) && command -v efibootmgr >/dev/null 2>&1; then
	if EBM="$(efibootmgr -v 2>&1)"; then
		BOOTCUR="$(sed -n 's/^BootCurrent:[[:space:]]*\([0-9A-Fa-f]\{4\}\).*/\1/p' <<<"$EBM")"
		if [[ -n "$BOOTCUR" ]]; then
			BOOTENTRY="$(grep -iE "^Boot${BOOTCUR}\*?[[:space:]]" <<<"$EBM" | head -n1)"
			LOADER_WIN="$(sed -n 's/.*File(\([^)]*\)).*/\1/p' <<<"$BOOTENTRY" | head -n1)"
			# HD(part,GPT,<PARTUUID>,start,size) -> the exact ESP the firmware used.
			ESP_PARTUUID="$(sed -n 's/.*HD([0-9]\+,GPT,\([0-9A-Fa-f-]\{36\}\),.*/\1/p' <<<"$BOOTENTRY" | head -n1)"
			ESP_PARTUUID="${ESP_PARTUUID,,}"
			info "efibootmgr BootCurrent = $BOOTCUR"
			prov "efibootmgr BootCurrent : $BOOTCUR"
			prov "active boot entry      : $BOOTENTRY"
		else
			warn "efibootmgr ran but BootCurrent is not reported"
			prov "efibootmgr BootCurrent : (not reported)"
		fi
	else
		warn "efibootmgr failed: $(head -n1 <<<"$EBM")"
		prov "efibootmgr             : failed ($(head -n1 <<<"$EBM"))"
	fi
elif (( UEFI )); then
	warn "efibootmgr not installed; falling back to common ESP paths"
	prov "efibootmgr             : not installed (using fallback paths)"
fi

# ============================================================================
#  3. Locate and (if needed) mount the ESP
# ============================================================================
if (( UEFI )); then
	# a) Exact partition the firmware booted from (PARTUUID in the boot entry).
	if [[ -n "$ESP_PARTUUID" && -e "/dev/disk/by-partuuid/$ESP_PARTUUID" ]]; then
		ESP_DEV="$(readlink -f "/dev/disk/by-partuuid/$ESP_PARTUUID")"
		ESP_HOW="PARTUUID $ESP_PARTUUID from active boot entry Boot$BOOTCUR"
	fi

	# b) A vfat filesystem already mounted at a usual ESP mountpoint.
	if [[ -z "$ESP_DEV" ]]; then
		for mp in /boot/efi /efi /boot; do
			if [[ "$(findmnt -nro FSTYPE --mountpoint "$mp" 2>/dev/null)" == vfat ]]; then
				ESP_DEV="$(findmnt -nro SOURCE --mountpoint "$mp")"
				ESP_HOW="vfat filesystem mounted at $mp"
				break
			fi
		done
	fi

	# c) First partition with the ESP type GUID.
	if [[ -z "$ESP_DEV" ]]; then
		ESP_DEV="$(lsblk -nrpo NAME,PARTTYPE 2>/dev/null \
			| awk -v g="$ESP_GUID" 'tolower($2) == g { print $1; exit }')"
		[[ -n "$ESP_DEV" ]] && ESP_HOW="partition type GUID $ESP_GUID"
	fi

	if [[ -n "$ESP_DEV" ]]; then
		# Reuse an existing mount if there is one.
		ESP="$(findmnt -nro TARGET --source "$ESP_DEV" 2>/dev/null | head -n1)"
		if [[ -n "$ESP" ]]; then
			info "ESP $ESP_DEV already mounted at $ESP"
		else
			# Otherwise mount it READ-ONLY: we only collect, never write.
			ESP="$ESP_TMP_MOUNT"
			mkdir -p "$ESP"
			if mnt_out="$(mount -o ro "$ESP_DEV" "$ESP" 2>&1)"; then
				MOUNTED=1
				ok "ESP $ESP_DEV mounted read-only at $ESP"
			else
				err "failed to mount ESP $ESP_DEV: $mnt_out"
				rmdir "$ESP" 2>/dev/null
				ESP=""
			fi
		fi
	fi
fi

[[ -n "$ESP" ]] || warn "ESP not found; shim/grub collection will be skipped"

prov ""
prov "ESP device             : ${ESP_DEV:-unknown}"
prov "ESP found via          : ${ESP_HOW:-n/a}"
prov "ESP mountpoint         : ${ESP:-not mounted}"

if [[ -n "$LOADER_WIN" && -n "$ESP" ]]; then
	SHIM_SRC="$(resolve_esp_path "$ESP" "$LOADER_WIN")"
	SHIM_REASON="firmware booted this exact loader (efibootmgr BootCurrent=$BOOTCUR -> File($LOADER_WIN))"
	prov "loader path (firmware) : $LOADER_WIN"
	prov "    -> this is the EFI binary UEFI launched this session (the shim)."
fi

# Fallback: common shim locations by distro if efibootmgr did not resolve one.
if [[ -z "$SHIM_SRC" && -n "$ESP" ]]; then
	for cand in \
		"/EFI/${OSID}/shimx64.efi" \
		"/EFI/ubuntu/shimx64.efi" \
		"/EFI/fedora/shimx64.efi" \
		"/EFI/debian/shimx64.efi" \
		"/EFI/BOOT/BOOTX64.EFI"
	do
		rp="$(resolve_esp_path "$ESP" "$cand")"
		if [[ -n "$rp" ]]; then
			SHIM_SRC="$rp"
			SHIM_REASON="fallback: first existing shim on the ESP (efibootmgr did not resolve a loader)"
			break
		fi
	done
fi

# GRUB is chain-loaded by shim from the SAME ESP directory.
if [[ -n "$SHIM_SRC" ]]; then
	SHIM_DIR="$(dirname "$SHIM_SRC")"
	GRUB_SRC="$(resolve_esp_path "$ESP" "${SHIM_DIR#"$ESP"}/grubx64.efi")"
	GRUB_REASON="GRUB chain-loaded by shim from the same ESP directory ($SHIM_DIR)"
fi

# Fallback for grub if shim dir had none.
if [[ -z "$GRUB_SRC" && -n "$ESP" ]]; then
	for cand in \
		"/EFI/${OSID}/grubx64.efi" \
		"/EFI/ubuntu/grubx64.efi" \
		"/EFI/fedora/grubx64.efi" \
		"/EFI/debian/grubx64.efi" \
		"/EFI/BOOT/grubx64.efi"
	do
		rp="$(resolve_esp_path "$ESP" "$cand")"
		if [[ -n "$rp" ]]; then
			GRUB_SRC="$rp"
			GRUB_REASON="fallback: first existing grubx64.efi on the ESP"
			break
		fi
	done
fi
prov ""

# ============================================================================
#  4. Collect the binaries
# ============================================================================
prov "----------------------------------------------------------------------------"
prov " COLLECTED FILES"
prov "----------------------------------------------------------------------------"

copy_with_prov "shim"    "$SHIM_SRC"    "shimx64.efi"    "${SHIM_REASON:-n/a}"
copy_with_prov "grub"    "$GRUB_SRC"    "grubx64.efi"    "${GRUB_REASON:-n/a}"
copy_with_prov "vmlinuz" "$VMLINUZ_SRC" "vmlinuz-$KVER"  "compressed kernel of the running release (uname -r = $KVER)"

# vmlinux: decompress the collected vmlinuz with extract-vmlinux.
EV_TMP="$OUT_DIR/.extract-vmlinux.$$"
EV="$(find_extract_vmlinux "$EV_TMP")"
if [[ -n "$EV" && -f "$OUT_DIR/vmlinuz-$KVER" ]]; then
	if "$EV" "$OUT_DIR/vmlinuz-$KVER" > "$OUT_DIR/vmlinux-$KVER" 2>/dev/null && [[ -s "$OUT_DIR/vmlinux-$KVER" ]]; then
		size="$(stat -c %s "$OUT_DIR/vmlinux-$KVER")"
		sha="$(sha256sum "$OUT_DIR/vmlinux-$KVER" | awk '{print $1}')"
		ftype="$(file -b "$OUT_DIR/vmlinux-$KVER" 2>/dev/null)"
		ok "vmlinux: extracted via extract-vmlinux ($EV)  (${size} bytes)"
		prov "[vmlinux]  vmlinux-$KVER"
		prov "    source : extract-vmlinux on vmlinuz-$KVER"
		prov "    tool   : $EV"
		prov "    type   : $ftype"
		prov "    size   : ${size} bytes"
		prov "    sha256 : $sha"
		prov "    why    : decompressed ELF of the booted kernel (same release $KVER)"
		prov ""
		[[ "$ftype" != *ELF* ]] && warn "extracted vmlinux is not an ELF - check kernel compression"
	else
		err "extract-vmlinux failed to decompress vmlinuz-$KVER"
		rm -f "$OUT_DIR/vmlinux-$KVER"
		prov "[vmlinux]  NOT COLLECTED (extract-vmlinux failed)"
		prov ""
	fi
else
	warn "vmlinux: extract-vmlinux unavailable or vmlinuz missing; skipped"
	prov "[vmlinux]  NOT COLLECTED (extract-vmlinux unavailable or vmlinuz missing)"
	prov ""
fi
[[ -f "$EV_TMP" ]] && rm -f "$EV_TMP"

# ============================================================================
#  5. Write provenance, fix ownership, unmount
# ============================================================================
printf '%s' "$PROV" > "$OUT_DIR/PROVENANCE.txt"
ok "provenance -> $OUT_SUB_NAME/PROVENANCE.txt"

# Hand ownership back to the invoking user when run under sudo.
if [[ -n "${SUDO_USER:-}" ]]; then
	chown -R "$SUDO_USER":"$(id -gn "$SUDO_USER" 2>/dev/null || echo "$SUDO_USER")" "$OUT_ROOT" 2>/dev/null \
		&& info "ownership handed to $SUDO_USER"
fi

# Unmount now (before a possible exec into the HTTP server, which skips the trap).
cleanup

ok "done. Boot chain in: $OUT_ROOT/$OUT_SUB_NAME"

# ============================================================================
#  6. Serve the folder over HTTP so the files can be pulled off the machine
# ============================================================================
# First non-loopback IPv4, for building a reachable URL.
MYIP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[[ -z "$MYIP" ]] && MYIP="<this-machine-ip>"
SERVE_CMD="python3 -m http.server $SERVE_PORT --directory \"$OUT_ROOT\""

echo
info "to copy the folder from another machine, serve it over HTTP:"
printf '    %s\n' "$SERVE_CMD"
printf '    then browse:  http://%s:%s/%s/\n' "$MYIP" "$SERVE_PORT" "No%20Symbols"
printf '    or pull it:   wget -r -np -nH http://%s:%s/\n' "$MYIP" "$SERVE_PORT"

if [[ "$SERVE" -eq 1 ]]; then
	echo
	ok "serving $OUT_ROOT on port $SERVE_PORT (Ctrl+C to stop)"
	exec python3 -m http.server "$SERVE_PORT" --directory "$OUT_ROOT"
fi

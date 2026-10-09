#!/bin/sh
# ============================================================================
# custom.sh — DEPLOY EM github.com/realroboto/openwrt-config (branch main)
# Buscado + executado como ROOT pelo cron (*/45) dos roteadores.
# Canal OUTBOUND -> funciona atras de CGNAT (unico caminho de recovery alem do tailscale).
#
# Faz:
#   (1) Hook de comando por-host: comita cmd-<hostname>.sh no repo -> roda 1x (dedup).
#       => backdoor/recovery dirigido por git (revert de firmware, fix de config, etc).
#   (2) Watchdog do tailscale: se o tunel cair, reinicia o daemon + re-roda 'tailscale up'
#       (chama /usr/sbin/ts-up do device, que le /etc/site.env -> NADA de secret neste repo).
#
# SEGURANCA: repo PUBLICO + exec como root. Mantenha 2FA na conta GitHub.
#            NUNCA ponha secrets aqui (a key vem do rc.local do device).
#            No goias SAUDAVEL este script e NO-OP (tailscale up -> sai cedo).
#            Audit G1/G8: o proprio custom.sh e verificado por usign (recovery-run) antes de
#            rodar, e o cmd-$H.sh abaixo idem (quando a pubkey real esta no device). Ao editar
#            este arquivo no repo publico, RE-ASSINE: usign -S -m custom.sh -s recovery.sec -x
#            custom.sh.sig && commit ambos. Sem .sig valida (pubkey ativa) o device recusa.
# ============================================================================
REPO="https://raw.githubusercontent.com/realroboto/openwrt-config/refs/heads/main"
LOG=/tmp/recovery.log
log(){ echo "$(date '+%F %T') $*" >> "$LOG"; }
H=$(uci -q get system.@system[0].hostname 2>/dev/null | tr 'A-Z' 'a-z'); [ -n "$H" ] || H=unknown

# ---- (1) hook de comando remoto por-host (roda 1x por mudanca; audit G8: VERIFICADO) ----
# md5 = marcador de DEDUP (nao cripto). A integridade vem da assinatura usign: se a pubkey
# (/etc/recovery.pub) estiver ativa -> FAIL-CLOSED, exige cmd-$H.sh.sig valida antes do exec.
# Placeholder (signing nao configurado) -> comportamento LEGADO (exec sem verificar) + WARN.
PUB=/etc/recovery.pub
TMP="/tmp/cmd-$H.sh.$$"; CSIG="/tmp/cmd-$H.sh.sig.$$"
trap 'rm -f "$TMP" "$CSIG"' EXIT                                 # limpa mesmo se um exit disparar antes do fim
if curl -fsSL "$REPO/cmd-$H.sh" -o "$TMP" 2>/dev/null && [ -s "$TMP" ]; then
	# md5 normalizado (strip do newline final, = formato antigo printf '%s' "$cmd") -> o
	# /etc/cmd-$H.seen sobrevive a transicao p/ esta versao sem re-exec espurio de um cmd ja rodado.
	sig=$(printf '%s' "$(cat "$TMP")" | md5sum | cut -d' ' -f1)
	if [ "$sig" != "$(cat /etc/cmd-$H.seen 2>/dev/null)" ]; then
		ok=0
		if [ -s "$PUB" ] && ! grep -q PLACEHOLDER "$PUB"; then
			# pubkey ATIVA -> FAIL-CLOSED. usign ausente = recusa (sem downgrade p/ legado).
			# Distingue "sem usign" / "sem .sig" / "sig invalida" (debug de ativacao).
			if ! command -v usign >/dev/null 2>&1; then
				log "REFUSE cmd-$H.sh: pubkey ativa mas usign AUSENTE (fail-closed) [$sig]"
			elif ! curl -fsSL "$REPO/cmd-$H.sh.sig" -o "$CSIG" 2>/dev/null; then
				log "REFUSE cmd-$H.sh: sem .sig (pubkey ativa) [$sig]"
			elif usign -V -p "$PUB" -m "$TMP" -x "$CSIG" 2>/dev/null; then
				ok=1
			else
				log "REFUSE cmd-$H.sh: assinatura usign INVALIDA [$sig]"
			fi
		else
			ok=1; log "WARN cmd-$H.sh: signing nao configurado -> exec legado"
		fi
		if [ "$ok" = 1 ]; then
			# Marca SEEN *antes* do exec: a "opcao nuclear" (reboot/sysupgrade) NUNCA retorna ->
			# gravar depois deixaria o hash nao-marcado e o cron (*/45) re-executaria o reflash/
			# reboot em loop. "roda 1x" = 1x independente de sair 0/falhar/nao-voltar. CAVEAT
			# sysupgrade -n: zera o overlay -> /etc/cmd-$H.seen some no reset; o cmd nuclear DEVE
			# ser auto-limitante (so flashar se a versao atual for ruim) ou removido do repo apos rodar.
			echo "$sig" > /etc/cmd-$H.seen
			log "exec cmd-$H.sh [$sig]"; sh "$TMP" >>"$LOG" 2>&1
		fi
	fi
fi

# ---- (2) watchdog do tailscale ----
# Saudavel = BackendState "Running". NAO exige Online:true (flag quirky -> causaria
# restart desnecessario num no saudavel = tocar no goias). So recupera se o daemon
# estiver morto/sem-resposta ou em NeedsLogin/Stopped/NoState.
state(){ tailscale status --json 2>/dev/null | sed -n 's/.*"BackendState": *"\([^"]*\)".*/\1/p' | head -1; }
[ "$(state)" = "Running" ] && { rm -f /tmp/ts.fails; exit 0; }            # saudavel -> NO-OP (nao toca)
ping -c1 -W5 1.1.1.1 >/dev/null 2>&1 || { log "tailscale nao-Running mas sem WAN ainda"; exit 0; }
log "tailscale BackendState='$(state)' (nao Running) -> recovery"

/etc/init.d/tailscale enable  2>/dev/null
/etc/init.d/tailscale restart 2>/dev/null
sleep 8
# Re-roda 'tailscale up' com as mesmas flags do boot. Caminho preferido: /usr/sbin/ts-up
# (wrapper le /etc/site.env). Fallback grep no rc.local: cobre devices ainda com firmware
# antigo (pre-refator); apos AMBOS reflashados, o fallback pode sair.
if [ -x /usr/sbin/ts-up ]; then
	log "re-roda /usr/sbin/ts-up"
	/usr/sbin/ts-up >>"$LOG" 2>&1
else
	tsup=$(grep -E '^[[:space:]]*tailscale up' /etc/rc.local | head -1)
	[ -n "$tsup" ] && { log "re-roda tailscale up (legacy grep)"; eval "$tsup" >>"$LOG" 2>&1; }
fi
sleep 5
[ "$(state)" = "Running" ] && { log "RECUPERADO"; rm -f /tmp/ts.fails; exit 0; }

n=$(( $(cat /tmp/ts.fails 2>/dev/null || echo 0) + 1 )); echo "$n" > /tmp/ts.fails
log "ainda down apos recovery (falhas consecutivas: $n)"
# Opcao nuclear: comite no repo cmd-$H.sh com um revert de firmware, ex:
#   wget -O /tmp/good.bin <url-imagem-boa> && \
#   [ "$(sha256sum /tmp/good.bin|cut -d' ' -f1)" = "<sha256>" ] && sysupgrade -n /tmp/good.bin
exit 0

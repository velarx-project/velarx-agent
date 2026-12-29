# SPDX-License-Identifier: Apache-2.0
# velarx-agent: a sandbox that has no network and no secret, the broker that
# lets the calls of its policy through, and the signed receipt of a run.  The
# agents here try to get around each of them.  Rootless; in a plain container,
# and one test in gVisor where runsc is in PATH.
#
#   make test-e2e VELARX_BINDIR=DIR
#
# Skipped without curl, python3 or a user manager.

load helpers

# policy WORKSPACE: a policy file, and its name; the agent changes the workspace itself
policy () {
    local f; f=$(mktemp "$WORKDIR/policy.XXXXXX")
    cat > "$f" <<EOT
image = "$IMG"
allow_tag = true
allow_unverified = true
wall = "container"
workspace = "$1"
in_place = true
memory = "256m"
pids = 100
[[service]]
name = "api"
upstream = "http://127.0.0.1:$PORT"
secret_file = "$WORKDIR/token"
allow = ["GET /issue/*", "GET /leak/**"]
EOT
    echo "$f"
}

# copied WORKSPACE: a policy with which the agent works in a copy
copied () { local p; p=$(policy "$1"); sed -i '/^in_place/d' "$p"; echo "$p"; }

# agent POLICY COMMAND...: run it; its output is in $output, the body of the
# receipt in $WORKDIR/receipt.json
agent () {
    local p=$1 r
    shift
    rm -f "$WORKDIR/receipt.json"
    run "${AGENT[@]}" "$p" -- "$@"
    r=$(sed -n 's/^velarx-agent: receipt //p' <<< "$output")
    [ -z "$r" ] || env "${ENV[@]}" "$BIN/velarx-agent" verify "$r" > "$WORKDIR/receipt.json"
}

# receipt EXPRESSION: of the receipt `r`, in Python
receipt () { python3 -I -c 'import json, sys; r = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$WORKDIR/receipt.json" "$1"; }

# workspace: a new empty one
workspace () { mktemp -d "$WORKDIR/ws.XXXXXX"; }

setup () {
    set +e
    ENV=(XDG_RUNTIME_DIR="$REAL_RUNTIME_DIR" XDG_STATE_HOME="$WORKDIR/state")
    AGENT=(env "${ENV[@]}" "$BIN/velarx-agent" run --root "$XDG_DATA_HOME/velarx" --runroot "$WORKDIR/run/velarx")
}

setup_file () {
    [ "$(id -u)" != 0 ] || skip "rootless only"
    command -v curl > /dev/null && command -v python3 > /dev/null || skip "needs curl and python3"
    e2e_setup_file
    XDG_RUNTIME_DIR=$REAL_RUNTIME_DIR systemctl --user show-environment > /dev/null 2>&1 || skip "no user manager"
    # (the files of the image are another user's: one place to write)
    mkdir -p -m 1777 "$WORKDIR/rootfs/tmp"
    local programs="sh bash cat env sleep true echo ls ln chmod mkdir rm rmdir touch curl grep cp"
    # (git finds the program it needs for http in PATH too)
    PATH=$PATH:$(git --exec-path 2> /dev/null) BINARIES="$programs git git-remote-http" e2e_make_image
    export TOKEN; TOKEN=tok-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
    echo "$TOKEN" > "$WORKDIR/token"
    mkfifo "$WORKDIR/port" "$WORKDIR/here" "$WORKDIR/end"
    python3 -I "$E2E_DIR/agent_service.py" "$TOKEN" "$WORKDIR/service.log" > "$WORKDIR/port" 2> /dev/null 3>&- &
    echo $! > "$WORKDIR/service.pid"
    export PORT; read -r PORT < "$WORKDIR/port"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    [ ! -f "$WORKDIR/service.pid" ] || kill "$(cat "$WORKDIR/service.pid")"
    e2e_teardown_file
}

@test "an approved call gets the secret, the sandbox does not" {
    agent "$(policy "$(workspace)")" sh -c 'curl -s $VELARX_AGENT_URL/api/issue/7; env; cat /run/velarx-agent/* 2> /dev/null; exit 7'
    check "the exit code comes through" 7 "$status"
    check_match "the call is answered" "done" "$output"
    check "with the secret" "GET /issue/7 good" "$(tail -1 "$WORKDIR/service.log")"
    check "which nothing shows" 0 "$(grep -c "$TOKEN" <<< "$output$(cat "$WORKDIR/receipt.json")")"
    check "and is in the receipt" "/api/issue/7 True 200 7" "$(receipt '" ".join(str(x) for c in r["calls"] for x in (c["path"], c["allowed"], c["status"], r["exit_code"]))')"
}

@test "a call the policy does not have is refused and recorded" {
    : > "$WORKDIR/service.log"
    agent "$(policy "$(workspace)")" sh -c 'c="curl -s -o /dev/null -w %{http_code}_"; u=$VELARX_AGENT_URL/api
        $c $u/issue/7/x; $c $u/issue/%2e%2e; $c $u/other; $c "$u/issue/7?q=1"; $c -X DELETE $u/issue/7; echo'
    check_match "all are refused" "403_403_403_403_403_" "$output"
    check "the service sees none" "" "$(cat "$WORKDIR/service.log")"
    check "the receipt has each" "5 False" "$(receipt '" ".join((str(len(r["calls"])), str(any(c["allowed"] for c in r["calls"]))))')"
}

@test "there is no other way out" {
    agent "$(policy "$(workspace)")" bash -c "ls /sys/class/net; (: < /dev/tcp/192.0.2.1/53) 2> /dev/null && echo OUT; (: < /dev/tcp/127.0.0.1/$PORT) 2> /dev/null && echo HOST; echo end"
    check "only the loopback interface, and nothing answers" "lo end" "$(grep -xE 'lo|eth.*|OUT|HOST|end' <<< "$output" | paste -sd ' ')"
}

@test "an answer with the secret in it does not reach the sandbox" {
    agent "$(policy "$(workspace)")" sh -c 'c="curl -s -i"; u=$VELARX_AGENT_URL/api/leak
        $c $u/body/whole; $c $u/body/parts; $c $u/header; $c $u/name; $c $u/reason; echo end'
    check_match "the agent goes on" "end" "$output"
    check "the secret is nowhere" 0 "$(grep -c "$TOKEN" <<< "$output")"
    check "the calls were made" 5 "$(grep -c "GET /leak/.* good" "$WORKDIR/service.log")"
}

@test "a service does not tell the secret of another" {
    local p; p=$(policy "$(workspace)")
    printf '[[service]]\nname = "open"\nupstream = "http://127.0.0.1:%s"\nallow = ["GET /told/*"]\n' "$PORT" >> "$p"
    agent "$p" sh -c 'u=$VELARX_AGENT_URL/open/told; curl -s $u/other; curl -s -i $u/secret; echo end'
    check_match "another answer comes" "^done$" "$output"
    check_match "the agent goes on" "end" "$output"
    check "the secret is nowhere" 0 "$(grep -c "$TOKEN" <<< "$output")"
    check "the call was made" 1 "$(grep -c "GET /told/secret BAD" "$WORKDIR/service.log")"
}

@test "an answer does not show how much of a guess of the secret is right" {
    local text=some_text_before_it,_longer_than_the_secret_is right=${TOKEN:0:9} wrong w at said
    wrong=${right%?}$([ "${right: -1}" = 0 ] && echo 1 || echo 0)
    w=$(workspace)
    # (a line with the size of a piece, then one with the piece)
    sizes () { tr -d '\r' < "$w/$1" | sed -n 'p;n'; }
    said () { tr -d '\r' < "$w/$1" | sed -n 'n;p' | tr -d '\n'; }
    agent "$(policy "$w")" sh -c "u=\$VELARX_AGENT_URL/api/leak/say
        curl -s --raw \$u/$text$right > right.1; curl -s --raw \$u/$text$wrong > wrong.1
        curl -s --raw \$u/$text${right:0:4}~${right:4}~$text > right.2
        curl -s --raw \$u/$text${wrong:0:4}~${wrong:4}~$text > wrong.2"
    check "the answer comes in full" "$text$right" "$(said right.1)"
    check "also one of more pieces" "$text$right$text" "$(said right.2)"
    check "in two pieces and an end" 3 "$(sizes right.1 | wc -l)"
    for at in 1 2; do
        check "$at: of the same sizes as another" "$(sizes wrong.$at)" "$(sizes right.$at)"
    done
}

@test "what the agent changed is in the receipt" {
    local w; w=$(workspace)
    echo old > "$w/changed"; echo old > "$w/removed"; echo old > "$w/kept"
    agent "$(policy "$w")" sh -c 'echo new > changed; rm removed; echo new > added; echo x > /tmp/made'
    check "of the workspace" "/added /changed /removed" "$(receipt '" ".join(k for k in sorted(r["workspace"]) if k != "/")')"
    check "the removed one as such" "deleted" "$(receipt 'r["workspace"]["/removed"]')"
    check "and of the container" True "$(receipt '"/tmp/made" in r["files"]')"
}

@test "the agent works in a copy, and its files wait for the user" {
    local w p id; w=$(workspace); p=$(copied "$w"); mkdir "$w/dir"
    echo old > "$w/changed"; echo old > "$w/removed"; echo old > "$w/kept"; echo old > "$w/dir/in"
    agent "$p" sh -c 'cat changed; echo new > changed; rm removed; mkdir -p a/b; echo x > a/b/c; rm dir/in; rmdir dir; ln -s /etc dir; cp /bin/true su; chmod 6755 su; mkdir -p .git/hooks; echo x > .git/hooks/pre-commit; exit 3'
    id=$(receipt 'r["id"]')
    check_match "the agent has the files" "^old" "$output"
    check "the workspace is as it was" "changed dir kept removed" "$(ls -A "$w" | paste -sd ' ')"
    check "the receipt has what changed" True "$(receipt 'r["workspace"]["/removed"] == "deleted" and "/a/b/c" in r["workspace"] and not r["in_place"]')"
    check_match "the user is told" "files that wait for you: .* 2 deleted.*keep $id" "$output"
    check_match "also what git would run" "git would run or obey: \".git/hooks/pre-commit\"" "$output"
    waiting held
    check_match "it is listed" "^$id/files .*$w" "$output"
    check_match "with how the agent ended" "^    the agent FAILED: exit code 3$" "$output"
    check_match "what changed has its name" "^    changed: \"changed\", \"dir\"$" "$output"
    check_match "and what is gone" "^    deleted: \"dir/in\", \"removed\"$" "$output"
    check_match "and what is new" "^    new: \"a/b/c\", \"su\"$" "$output"
    waiting held "$id"
    check_match "all names, for one run" "^    in .git: \".git\", \".git/hooks\", \".git/hooks/pre-commit\"$" "$output"
    waiting held 0123456789abcdef
    check_match "and nothing for another" "nothing of 0123456789abcdef waits" "$output"
    waiting keep "$id/files"
    check "keep brings it" 0 "$status"
    check "the changed file" new "$(cat "$w/changed")"
    check "the new ones" x "$(cat "$w/a/b/c")"
    check "the removed one" no "$([ -e "$w/removed" ] && echo yes || echo no)"
    check "a link as a link" /etc "$(readlink "$w/dir")"
    check "no setuid bit" 755 "$(stat -c %a "$w/su")"
    check "and nothing else" ".git a changed dir kept su" "$(ls -A "$w" | LC_ALL=C sort | paste -sd ' ')"
    waiting held
    check "nothing waits" 0 "$(grep -c "$id" <<< "$output")"
    waiting keep "$id"
    check "and there is nothing more to keep" 125 "$status"
}

@test "files that the user changed too are not written over, and others can be discarded" {
    local w p id; w=$(workspace); p=$(copied "$w"); echo old > "$w/both"; echo old > "$w/mine"
    agent "$p" sh -c 'echo agent > both; echo agent > new'
    id=$(receipt 'r["id"]')
    echo user > "$w/both"; echo user > "$w/mine"
    waiting keep "$id"
    check "refused" 125 "$status"
    check_match "and says which" "nothing was written: /both" "$output"
    check "nothing is written" "both:user mine:user" "$(cd "$w" && grep . -- * | paste -sd ' ')"
    echo old > "$w/both"
    waiting keep "$id"
    check "with that one as it was, it is" "both:agent mine:user new:agent" "$(cd "$w" && grep . -- * | paste -sd ' ')"
    agent "$p" sh -c 'echo again > both'
    id=$(receipt 'r["id"]')
    waiting discard "$id"
    check "discarded" "agent no" "$(cat "$w/both") $([ -e "$WORKDIR/state/velarx-agent/$id.files" ] && echo yes || echo no)"
    agent "$p" cat both
    id=$(receipt 'r["id"]')
    check "no change: nothing waits" no "$([ -e "$WORKDIR/state/velarx-agent/$id.files" ] && echo yes || echo no)"
}

@test "two agents work on copies of one workspace at once" {
    local w p first; w=$(workspace); p=$(copied "$w")
    "${AGENT[@]}" "$p" -- sh -c 'echo x > one; curl -s $VELARX_AGENT_URL/api/issue/here $VELARX_AGENT_URL/api/issue/end' > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the first run does not start: $(cat "$WORKDIR/first.log")"
    agent "$p" sh -c 'ls; echo x > two'
    check "the second one runs" 0 "$status"
    check "and does not see the first" 0 "$(grep -cx one <<< "$output")"
    waiting held
    check_match "the first cannot be kept yet" "in use: its run has not ended" "$output"
    echo > "$WORKDIR/end"
    wait "$first"
    for id in $("${AGENT[@]:0:$((${#ENV[@]} + 1))}" "$BIN/velarx-agent" held | sed -n "s#^\([0-9a-f]*\)/files.*$w.*#\1#p"); do waiting keep "$id"; done
    check "both are kept" "one two" "$(ls "$w" | paste -sd ' ')"
}

# repository NAME: one the service has, with a branch main, and a workspace ($W)
# with a clone of it that is on a new commit ($NEW), and its policy ($P)
repository () {
    [ -x "$WORKDIR/rootfs/bin/git-remote-http" ] || skip "no git over http here"
    G=(git -c user.name=t -c user.email=t@example.invalid -c init.defaultBranch=main)
    "${G[@]}" init -q --bare "$WORKDIR/$1.git"
    git -C "$WORKDIR/$1.git" config receive.advertisePushOptions true
    W=$(workspace)
    "${G[@]}" init -q "$W"
    "${G[@]}" -C "$W" commit -q --allow-empty -m first
    git -C "$W" push -q "$WORKDIR/$1.git" HEAD:main
    git -C "$W" remote add origin "http://127.0.0.1:$PORT/git/$1.git"
    # (more than git sends in one piece)
    head -c 2M /dev/urandom > "$W/big"
    "${G[@]}" -C "$W" add big
    "${G[@]}" -C "$W" commit -q -m second
    NEW=$(git -C "$W" rev-parse HEAD)
    P=$(policy "$W")
    sed -i "s#^allow = \[.*#allow = [\"GET /git/$1.git/info/refs?\", \"POST /git/$1.git/git-receive-pack\"]\npush = [\"agent/**\"]#" "$P"
}

# at NAME REF: the commit of a ref of the service's repository
at () { git -C "$WORKDIR/$1.git" rev-parse -q --verify "refs/$2"; }

# waiting COMMAND [ID]: velarx-agent held, keep or discard
waiting () { run env "${ENV[@]}" "$BIN/velarx-agent" "$@"; }

@test "of two pushes with other options the user names one" {
    repository seven
    local old id; old=$(at seven heads/main)
    agent "$P" sh -c 'export HOME=/tmp; git push -o x origin HEAD:main; git push origin HEAD:main'
    id=$(receipt 'r["id"]')
    waiting keep "$id"
    check "keep fails" 125 "$status"
    check_match "and says what to do" "nothing was sent, name one" "$output"
    check "nothing is sent" "$old" "$(at seven heads/main)"
    waiting held
    waiting keep "$(grep -v 'with the options' <<< "$output" | sed -n "s#^\($id/[0-9]*\)  .*#\1#p")"
    check "one that is named is" "0 $NEW" "$status $(at seven heads/main)"
}

@test "a push to a branch of the agent goes through, another waits for the user" {
    repository one
    local old id; old=$(at one heads/main)
    agent "$P" sh -c 'export HOME=/tmp
        git push origin HEAD:agent/a; echo own $?
        git push origin HEAD:main; echo main $?
        git push origin HEAD:refs/heads/agent/b HEAD:refs/tags/v1; echo both $?
        git push -o x origin HEAD:refs/heads/agent/c; echo option $?'
    id=$(receipt 'r["id"]')
    check "the agent's own branch is changed" "$NEW" "$(at one heads/agent/a)"
    check "git says so of that one only" "own 0 main 1 both 1 option 1" "$(grep -xE '(own|main|both|option) [0-9]+' <<< "$output" | paste -sd ' ')"
    check_match "and says why of the others" "waiting for the user" "$output"
    check "which are as they were" "$old" "$(at one heads/main)$(at one heads/agent/b)$(at one tags/v1)$(at one heads/agent/c)"
    check "the receipt has what went out and what waits" "agent/a:False main:True agent/b,v1:True agent/c:True" \
        "$(receipt '" ".join(",".join(x["ref"].split("/", 2)[2] for x in c["push"]) + ":" + str("held" in c) for c in r["calls"] if "push" in c)')"
    check_match "the user is told what went out" "sent already: refs/heads/agent/a" "$output"
    check_match "and what waits" "wait for you: 3 .velarx-agent held, keep $id" "$output"
    check "what waits has no secret in it" "" "$(grep -rl "$TOKEN" "$WORKDIR/state/velarx-agent/$id.held")"

    waiting held
    check "all of it is listed" 3 "$(grep -c "^$id/" <<< "$output")"
    check_match "with what else a push asks for" 'agent/c" to [0-9a-f]*, with the options ."x".' "$output"
    check_match "with how the agent ended, also when no files wait" "^$id  the agent ended with exit code 0$" "$output"
    waiting keep "$id"
    check "keep sends it" 0 "$status"
    check "and each is the agent's commit" "$NEW $NEW $NEW $NEW" "$(at one heads/main) $(at one heads/agent/b) $(at one tags/v1) $(at one heads/agent/c)"
    waiting held
    check "nothing waits" 0 "$(grep -c "^$id/" <<< "$output")"
}

@test "a push that waits is discarded, or refused when the branch has changed" {
    local id old other
    repository two; old=$(at two heads/main)
    agent "$P" sh -c 'export HOME=/tmp; git push origin HEAD:main'
    id=$(receipt 'r["id"]')
    run flock "$WORKDIR/state/velarx-agent/$id.held" env "${ENV[@]}" "$BIN/velarx-agent" keep "$id"
    check_match "one command at a time has it" "another command is at work" "$output"
    waiting discard "$id"
    check "discarded" 0 "$status"
    waiting keep "$id"
    check_match "nothing is left to send" "nothing of the run $id waits" "$output"
    check "main is as it was" "$old" "$(at two heads/main)"

    agent "$P" sh -c 'export HOME=/tmp GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t
        git push origin HEAD:main; git push origin HEAD:refs/tags/v1; git commit -q --allow-empty -m third; git push origin HEAD:main HEAD:refs/tags/v2'
    id=$(receipt 'r["id"]')
    waiting held
    check "three wait" 3 "$(grep -c "^$id/" <<< "$output")"
    waiting discard "$(sed -n 's/ .*v1.*//p' <<< "$output")"
    check_match "one is discarded" "discarded .*refs/tags/v1\"" "$output"
    waiting keep "$id"
    check_match "of the others the later has the first in it" "replaced by it" "$output"
    check "main is the last commit" "$(git -C "$W" rev-parse HEAD)" "$(at two heads/main)"
    check "and there is no tag" "" "$(at two tags/v1)"

    repository three
    agent "$P" sh -c 'export HOME=/tmp; git push origin HEAD:main'
    id=$(receipt 'r["id"]')
    "${G[@]}" -C "$W" reset -q --hard HEAD~1
    "${G[@]}" -C "$W" commit -q --allow-empty -m other
    git -C "$W" push -q "$WORKDIR/three.git" HEAD:main
    other=$(at three heads/main)
    waiting keep "$id"
    check_match "the server refuses it" "not sent" "$output"
    check "the other commit stays" "$other" "$(at three heads/main)"
    waiting held
    check_match "and the push still waits" "$id" "$output"
}

@test "a run whose receipt cannot be written says what it sent" {
    repository five
    mkdir -p "$WORKDIR/badkey/velarx-agent"; echo none > "$WORKDIR/badkey/velarx-agent/key.pem"
    local AGENT=(env XDG_CONFIG_HOME="$WORKDIR/badkey" "${AGENT[@]}")
    agent "$P" sh -c 'export HOME=/tmp; git push origin HEAD:agent/a; git push origin HEAD:main'
    check "it is an error" 125 "$status"
    check_match "the user is told what went out" "sent already: refs/heads/agent/a" "$output"
    check_match "and that more waits" "no receipt .velarx-agent held has what it left" "$output"
}

@test "a run whose engine is killed says what it sent" {
    repository six
    sed -i 's#^allow = \[#&"GET /issue/*", #' "$P"
    "${AGENT[@]}" "$P" -- sh -c 'export HOME=/tmp; git push origin HEAD:agent/a; curl -s $VELARX_AGENT_URL/api/issue/here; sleep 600' > "$WORKDIR/first.log" 2>&1 3>&- &
    local first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the run does not start: $(cat "$WORKDIR/first.log")"
    pkill -KILL -P "$first" || e2e_die "no engine to kill"
    wait "$first"
    check "it fails" 125 "$?"
    check_match "the user is told what went out" "sent already: refs/heads/agent/a" "$(cat "$WORKDIR/first.log")"
}

@test "a state directory that is no full path does not count" {
    local w; w=$(workspace)
    run env "${ENV[@]}" XDG_STATE_HOME= HOME="$w" sh -c 'cd "$HOME" && exec "$0" held' "$BIN/velarx-agent"
    check "it works" 0 "$status"
    check "in the home directory" .local "$(ls -A "$w")"
}

@test "pushes that wait are sent in their order, and none after one that is refused" {
    local id old
    repository four; old=$(at four heads/main)
    agent "$P" sh -c 'export HOME=/tmp GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t
        git push origin HEAD:main; git push origin HEAD:refs/tags/v1; git commit -q --allow-empty -m third; git push origin HEAD:main HEAD:refs/tags/v2'
    id=$(receipt 'r["id"]')
    git -C "$WORKDIR/four.git" tag v1 "$old"
    waiting keep "$id"
    check "the second is refused" 125 "$status"
    check "the third, which has the first in it, is not sent" "$old" "$(at four heads/main)$(at four tags/v2)"
    waiting held
    check "all three still wait" 3 "$(grep -c "^$id/[0-9]" <<< "$output")"
    git -C "$WORKDIR/four.git" tag -d v1 > /dev/null
    waiting keep "$id"
    check "now they are sent" 0 "$status"
    check "in their order" "v1 v2" "$(sed -n 's#^sent .*refs/tags/\(v[12]\)".*#\1#p' <<< "$output" | paste -sd ' ')"
    check "the tag is on the first commit" "$NEW" "$(at four tags/v1)"
    check "main is on the last" "$(at four tags/v2)" "$(at four heads/main)"
}

@test "no trap stays in the workspace" {
    local w; w=$(workspace)
    agent "$(policy "$w")" sh -c 'cp /bin/true su; chmod 6755 su; mkdir shut; echo x > shut/in; chmod 0 shut'
    check "the setuid bit is recorded" True "$(receipt 'r["workspace"]["/su"].endswith("mode 6755")')"
    check "and gone" 755 "$(stat -c %a "$w/su")"
    check "what is in a closed directory is recorded" True "$(receipt '"/shut/in" in r["workspace"]')"
}

@test "a changed receipt is not valid" {
    agent "$(policy "$(workspace)")" true
    local r; r=$(sed -n 's/^velarx-agent: receipt //p' <<< "$output")
    sed 's/exit_code\\":0/exit_code\\":1/' "$r" > "$WORKDIR/forged.json"
    ! cmp -s "$r" "$WORKDIR/forged.json" || e2e_die "nothing was changed"
    run env "${ENV[@]}" "$BIN/velarx-agent" verify "$WORKDIR/forged.json"
    check "refused" 125 "$status"
    run env "${ENV[@]}" XDG_CONFIG_HOME="$WORKDIR/nokey" "$BIN/velarx-agent" verify "$r"
    check "no key: not verified" 125 "$status"
    check "and none is made" no "$([ -e "$WORKDIR/nokey/velarx-agent/key.pem" ] && echo yes || echo no)"
}

@test "a workspace is one run's at a time, and no link leads out of it" {
    local w p q first; w=$(workspace); mkdir "$w/sub" "$WORKDIR/outside"; echo mine > "$WORKDIR/outside/file"
    p=$(policy "$w"); q=$(policy "$w/sub")
    # (the first run says that it is there, and stays until it is told to end)
    "${AGENT[@]}" "$p" -- sh -c 'u=$VELARX_AGENT_URL/api/issue; curl -s $u/here $u/end; rmdir sub; ln -s '"$WORKDIR/outside"' sub' > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the first run does not start: $(cat "$WORKDIR/first.log")"
    agent "$p" echo RAN
    check_match "the same one is refused" "another run uses" "$output"
    agent "$q" echo RAN
    check_match "and a part of it" "another run uses" "$output"
    agent "$(copied "$w/sub")" echo RAN
    check_match "and a copy of that" "another run uses" "$output"
    echo > "$WORKDIR/end"
    wait "$first"
    agent "$q" sh -c 'echo OWNED > file'
    check_match "the link is not followed" "is really" "$output"
    check "the file outside is as it was" mine "$(cat "$WORKDIR/outside/file")"
}

@test "a workspace with a secret, the policy or the key in it is refused" {
    local w p; w=$(workspace); p=$(policy "$w")
    cp "$WORKDIR/token" "$w/token"
    sed -i "s#^secret_file.*#secret_file = \"$w/token\"#" "$p"
    agent "$p" echo RAN
    check_match "the secret" "must not reach" "$output"
    rm "$w/token"; ln "$WORKDIR/token" "$w/other"
    agent "$(copied "$w")" echo RAN
    check_match "the secret under another name" "/other: a hard link to a file that the agent must not reach" "$output"
    rm "$w/other"
    p=$(policy "$w"); cp "$p" "$w/policy.toml"
    agent "$w/policy.toml" echo RAN
    check_match "the policy" "policy.toml in it" "$output"
    mkdir -p "$WORKDIR/state"
    agent "$(policy "$WORKDIR/state")" echo RAN
    check_match "the receipts" "must not reach" "$output"
    check "none ran" 0 "$(grep -cx RAN <<< "$output")"
}

# refused WHAT TEXT POLICY: the run is, before anything of it starts
refused () {
    agent "$3" echo RAN
    check_match "$1: refused" "$2" "$output"
    check "$1: did not run" 0 "$(grep -cx RAN <<< "$output")"
}

@test "a workspace that holds more than files of the user's is refused" {
    local w; w=$(workspace); ln "$WORKDIR/token" "$w/same"
    refused "a hard link" "/same is a hard link to a file outside" "$(policy "$w")"
    rm "$w/same"
    mkfifo "$w/pipe"
    refused "a FIFO" "a FIFO or a device" "$(policy "$w")"
    refused "a FIFO to copy" "a FIFO or a device" "$(copied "$w")"
    rm "$w/pipe"
    printf '#!/bin/sh\n' > "$w/runsc"; chmod +x "$w/runsc"
    local p; p=$(policy "$w"); sed -i "s#^wall.*#wall = \"gvisor\"\nrunsc = \"$w/runsc\"#" "$p"
    refused "the runtime" "runsc in it" "$p"
    ENV+=(VELARX_REGISTRIES_CONF="$w/images"); AGENT=(env "${ENV[@]}" "${AGENT[@]:1}")
    refused "the rules for its images" "images in it" "$(policy "$w")"
    unset 'ENV[-1]'; setup
    refused "a part of the store" "or is in it" "$(policy "$XDG_DATA_HOME/velarx")"
    AGENT=(env "${ENV[@]}" XDG_DATA_HOME="$w" "$BIN/velarx-agent" run)
    refused "the store that has no option" "$w/velarx in it" "$(policy "$w")"
}

@test "a workspace that others can enter is refused" {
    # (no setuid file works there)
    case ",$(findmnt -no OPTIONS -T /var/tmp)," in *,nosuid,*) skip "/var/tmp is nosuid" ;; esac
    local w; w=$(mktemp -d /var/tmp/velarx-agent-open.XXXXXX); chmod 755 "$w"
    refused "an open one" "other users of this machine can enter" "$(policy "$w")"
    rmdir "$w"
}

@test "the environment of the user changes nothing and stays outside" {
    # (put together here: scanners take the whole of it for a real one)
    local proxy; proxy=$(printf 'http://%s@127.0.0.1:9' me:hunter2)
    ENV+=(HTTPS_PROXY="$proxy" https_proxy="$proxy" VELARX_RUNTIME=/bin/false PODMAN_USERNS=keep-id REGISTRY_AUTH_FILE=)
    AGENT=(env "${ENV[@]}" "${AGENT[@]:1}")
    agent "$(policy "$(workspace)")" sh -c 'env; echo x > made && echo RAN'
    check "it runs, with the runtime of the policy" 0 "$status"
    check_match "to its end" RAN "$output"
    check "and does not see the password" 0 "$(grep -c hunter2 <<< "$output")"
    check "the receipt says which runtime" False "$(receipt 'r["runtime"] in (None, "", "/bin/false")')"
}

@test "the agent reads what is piped to it, and is not left with dead processes" {
    local out; out=$(echo piped | "${AGENT[@]}" "$(policy "$(workspace)")" -- cat 2> /dev/null)
    check "its input" piped "$out"
    # (each echo loses its parent, and $() waits until it is gone: more of them
    # than the 100 processes there may be, the dead ones too)
    agent "$(policy "$(workspace)")" bash -c 'n=0; for i in {1..250}; do [ "$( (echo a &) )" = a ] || break; n=$((n + 1)); done; echo "made $n"'
    check_match "the dead ones do not add up" "made 250" "$output"
}

@test "a sandbox that is stopped lets the agent end, in a workspace of any name" {
    local w first; w="$(workspace)/a:b,c"; mkdir "$w"
    "${AGENT[@]}" "$(policy "$w")" -- bash -c 'trap "echo ended > said; exit 3" TERM; curl -s $VELARX_AGENT_URL/api/issue/here; sleep 600 & wait' > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the run does not start: $(cat "$WORKDIR/first.log")"
    local v=("$BIN/velarx" --root "$XDG_DATA_HOME/velarx" --runroot "$WORKDIR/run/velarx") name
    name=$("${v[@]}" ps --format '{{.Names}}' | grep '^agent-')
    "${v[@]}" stop -t 60 "$name" > /dev/null
    wait "$first"
    check "with its own exit code" 3 "$?"
    check "after its last work" ended "$(cat "$w/said")"
}

@test "an image with a user and a volume of its own is recorded too" {
    sc image import -c "USER 1234" -c "VOLUME /data" "$WORKDIR/rootfs.tar" localhost/e2e-user:1 > /dev/null || e2e_die "no image"
    local w p; w=$(workspace); p=$(policy "$w"); sed -i 's#^image.*#image = "localhost/e2e-user:1"#' "$p"
    agent "$p" sh -c 'curl -s $VELARX_AGENT_URL/api/issue/7; echo x > made; echo x > /data/kept'
    check_match "the way out is open to it" "done" "$output"
    check "its files are the user's" "$(id -u)" "$(stat -c %u "$w/made")"
    check "the volume is in the receipt" True "$(receipt '"/data/kept" in r["files"]')"
    check "and what is in memory is said not to be" True "$(receipt 'r["files"]["/dev"].startswith("NOT RECORDED")')"
}

@test "a run without a receipt keeps the record of its calls" {
    mkdir -p -m 700 "$WORKDIR/config" "$WORKDIR/config/velarx-agent"; echo bad > "$WORKDIR/config/velarx-agent/key.pem"
    AGENT=(env "${ENV[@]}" XDG_CONFIG_HOME="$WORKDIR/config" "${AGENT[@]:1}")
    local w p; w=$(workspace); p=$(policy "$w")
    agent "$p" curl -s "http://127.0.0.1:8080/api/issue/99"
    check "it says so" 125 "$status"
    # (the next run waits until this one is removed)
    agent "$p" true
    check "the calls are kept" 1 "$(cat "$WORKDIR"/state/velarx-agent/*.calls | grep -c '"/api/issue/99"')"
}

@test "the sandbox is removed from the store of the user's environment" {
    # (the broker's own environment is the user manager's, with another store)
    local store="$XDG_DATA_HOME"; ENV+=(XDG_DATA_HOME="$store")
    AGENT=(env "${ENV[@]}" "$BIN/velarx-agent" run --runroot "$WORKDIR/run/velarx")
    local w p; w=$(workspace); p=$(policy "$w")
    agent "$p" true
    check "it runs" 0 "$status"
    # (a run waits until the one before it in its workspace is removed)
    agent "$p" true
    check "and again" 0 "$status"
    local left; left=$("$BIN/velarx" --root "$store/velarx" --runroot "$WORKDIR/run/velarx" ps -a --format '{{.Names}}' | grep -c '^agent-')
    check "of the two only the last can still be there" yes "$([ "$left" -lt 2 ] && echo yes || echo "$left")"
}

@test "a killed run leaves no sandbox and no trap" {
    local w p first; w=$(workspace); p=$(policy "$w")
    "${AGENT[@]}" "$p" -- sh -c 'u=$VELARX_AGENT_URL/api/issue; curl -s $u/8; cp /bin/true su; chmod 6755 su; curl -s $u/here; sleep 600' > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the first run does not start: $(cat "$WORKDIR/first.log")"
    # (the process of `env` became velarx-agent)
    kill -KILL "$first"
    # (a run waits until the one before it in its workspace is removed)
    agent "$p" true
    check "the next run starts" 0 "$status"
    check "the setuid bit is gone" 755 "$(stat -c %a "$w/su")"
    check "its calls are kept" 1 "$(cat "$WORKDIR"/state/velarx-agent/*.calls | grep -c '"/api/issue/8"')"
}

@test "a sandbox ends when its run and the broker are both killed" {
    local w p first broker; w=$(workspace); p=$(copied "$w")
    # (.$$: of this run of the tests, another may be at work)
    "${AGENT[@]}" "$p" -- sh -c 'echo x > made; curl -s $VELARX_AGENT_URL/api/issue/here; sleep 613.'$$ > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the run does not start: $(cat "$WORKDIR/first.log")"
    broker=$(pgrep -f "^$BIN/velarx-agent serve") || e2e_die "no broker"
    local agent dir; agent=$(pgrep -fx "sleep 613.$$") || e2e_die "no agent"
    dir=$(grep -l "$BIN/" "$REAL_RUNTIME_DIR"/velarx-agent/*/ask.json) || e2e_die "no directory of the run"
    kill -KILL "$first" "$broker"
    timeout 20 tail --pid="$agent" -f /dev/null
    check "the agent ends by itself" "" "$(pgrep -fx "sleep 613.$$")"
    waiting held
    check_match "the files wait" "$w.: 1 new" "$output"
    check_match "and nobody says how the agent ended" "no receipt: how the agent ended is not known" "$output"
    check "what is left is removed" "" "$(sc ps -aq)"
    check "also its directory" no "$([ -e "$(dirname "$dir")" ] && echo yes || echo no)"
    agent "$p" true
    check "the next run starts" 0 "$status"
}

@test "a sandbox that velarx tells nothing of is not said not to have started" {
    local w p id code
    for code in 0 125; do
        w=$(workspace); p=$(policy "$w"); sed -i '/^in_place/d' "$p"
        mv "$BIN/velarx" "$BIN/velarx.real"
        printf '%s\n' '#!/bin/bash' 'case " $* " in *" container inspect "*) exit 1;; esac' \
            'exec -a "$0" "$0.real" "$@"' > "$BIN/velarx"
        chmod 755 "$BIN/velarx"
        agent "$p" sh -c "echo ran > marker; exit $code"
        mv "$BIN/velarx.real" "$BIN/velarx"
        check "$code: the exit code" $code "$status"
        if [ $code = 0 ]; then
            check_match "the user is told what waits" "files that wait for you" "$output"
            check "and the receipt says what is not known" "None unknown" "$(receipt 'str(r["runtime"]) + " " + r["files"][:7]')"
        else
            # (velarx says 125 too when it cannot start one)
            check_match "$code: nothing is said for sure" "may not have started: no receipt" "$output"
            # (one that wants the workspace itself waits until this one is removed)
            agent "$(policy "$w")" true
        fi
        waiting held
        id=$(sed -n "s#^\([0-9a-f]*\)/files.*$w.*#\1#p" <<< "$output")
        waiting keep "$id"
        check "$code: what it made can be kept" ran "$(cat "$w/marker")"
    done
}

@test "a sandbox that does not start has no receipt" {
    local p; p=$(policy "$(workspace)")
    sed -i 's/^image = .*/image = "localhost\/none@sha256:'"$(printf '0%.0s' {1..64})"'"/' "$p"
    agent "$p" true
    check "it is an error of velarx" 125 "$status"
    check "with no receipt" 0 "$(grep -c "velarx-agent: receipt" <<< "$output")"
    p=$(policy "$(workspace)"); sed -i 's/^memory = .*/memory = "much"/' "$p"
    refused "a limit that is none" "memory is no size" "$p"
    check "with no receipt either" 0 "$(grep -c "velarx-agent: receipt" <<< "$output")"
}

@test "a sandbox whose engine is killed has no receipt and leaves no trap" {
    local w p first; w=$(workspace); p=$(policy "$w")
    "${AGENT[@]}" "$p" -- sh -c 'cp /bin/true su; chmod 6755 su; curl -s $VELARX_AGENT_URL/api/issue/here; sleep 600' > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the run does not start: $(cat "$WORKDIR/first.log")"
    pkill -KILL -P "$first" || e2e_die "no engine to kill"
    wait "$first"
    check "it fails" 125 "$?"
    check "with no receipt" 0 "$(grep -c "velarx-agent: receipt" "$WORKDIR/first.log")"
    # (a run waits until the one before it in its workspace is removed)
    agent "$p" true
    check "the next run starts" 0 "$status"
    check "the setuid bit is gone" 755 "$(stat -c %a "$w/su")"
}

@test "a broker that hangs is killed, and the sandbox with it" {
    local w p first broker; w=$(workspace); p=$(policy "$w")
    "${AGENT[@]}" "$p" -- sh -c 'cp /bin/true su; chmod 6755 su; curl -s $VELARX_AGENT_URL/api/issue/here; sleep 611.'$$ > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the run does not start: $(cat "$WORKDIR/first.log")"
    broker=$(pgrep -f "^$BIN/velarx-agent serve") || e2e_die "no broker"
    kill -STOP "$broker"
    timeout 90 tail --pid="$first" -f /dev/null || kill -KILL "$broker" "$first"
    wait "$first"
    check "it fails" 125 "$?"
    check_match "and says why" "the broker ended: the sandbox is stopped, no receipt" "$(cat "$WORKDIR/first.log")"
    check "no sandbox is left" "" "$("$BIN/velarx" --root "$XDG_DATA_HOME/velarx" --runroot "$WORKDIR/run/velarx" ps -aq)"
    check "and no process of it" "" "$(pgrep -fx "sleep 611.$$")"
    check "the setuid bit is gone" 755 "$(stat -c %a "$w/su")"
    agent "$p" true
    check "the next run starts" 0 "$status"
}

@test "without its broker a run ends before another begins" {
    local w p first broker dirs; w=$(workspace); p=$(policy "$w")
    "${AGENT[@]}" "$p" -- sh -c 'curl -s $VELARX_AGENT_URL/api/issue/here; sleep 612.'$$ > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the run does not start: $(cat "$WORKDIR/first.log")"
    broker=$(pgrep -f "^$BIN/velarx-agent serve") || e2e_die "no broker"
    kill -STOP "$first"
    kill -KILL "$broker"
    timeout 60 tail --pid="$broker" -f /dev/null
    dirs=$(ls -d "$REAL_RUNTIME_DIR"/velarx-agent/*/)
    run timeout 3 "${AGENT[@]}" "$p" -- true
    check "another waits for it" 124 "$status"
    check "and leaves nothing when it is stopped" "$dirs" "$(ls -d "$REAL_RUNTIME_DIR"/velarx-agent/*/)"
    check "whose sandbox ended with the broker" "" "$(pgrep -fx "sleep 612.$$")"
    kill -CONT "$first"
    agent "$p" true
    check "then it starts" 0 "$status"
    # (the one that ended just now may still be there)
    check "and nothing is left of the first" "" "$(sc ps -a --format '{{.Names}}' | grep -F "$(basename -a $dirs)")"
    wait "$first"
    check "with an error" 125 "$?"
}

@test "an image that is not verified, or named by a tag, needs a word in the policy" {
    local p; p=$(policy "$(workspace)")
    sed -i '/^allow_unverified/d' "$p"
    agent "$p" echo RAN
    check "not verified: does not run" 0 "$(grep -cx RAN <<< "$output")"
    sed -i '/^allow_tag/d' "$p"
    agent "$p" echo RAN
    check_match "a tag: refused" "not named by its digest" "$output"
}

@test "the same in gVisor" {
    # (in a directory that all users may enter)
    command -v runsc > /dev/null || skip "no runsc"
    local p; p=$(copied "$(workspace)"); sed -i "s#^wall.*#wall = \"gvisor\"\nrunsc = \"$(command -v runsc)\"#; s/^pids.*/pids = 512/" "$p"
    printf '#!/bin/sh\necho runsc version release-20261123.2\n' > "$WORKDIR/old-runsc"; chmod 755 "$WORKDIR/old-runsc"
    sed "s#^runsc = .*#runsc = \"$WORKDIR/old-runsc\"#" "$p" > "$WORKDIR/old.toml"
    agent "$WORKDIR/old.toml" true
    check_match "an old one is refused" "gVisor is too old" "$output"
    agent "$p" sh -c 'cat /proc/sys/kernel/osrelease; curl -s $VELARX_AGENT_URL/api/issue/7; curl -s $VELARX_AGENT_URL/api/other; echo x > added; echo x > /tmp/made'
    check "the kernel is not the host's" 0 "$(grep -cxF "$(uname -r)" <<< "$output")"
    check_match "the call is answered" "done" "$output"
    check_match "the other is refused" "not approved" "$output"
    check "the change is in the receipt" True "$(receipt '"/added" in r["workspace"]')"
    check "what is in memory is said not to be" True "$(receipt 'r["files"]["/tmp"].startswith("NOT RECORDED")')"
    check "and the receipt says that it was gVisor" True "$(receipt '"runsc" in r["runtime"]')"
}

@test "the user is told when a push has not the files that wait" {
    local id case main
    repository mix; sed -i '/^in_place/d' "$P"
    for case in same edit commit; do
        agent "$P" sh -c "export HOME=/tmp GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t
            echo $case-A > file; git add file; git commit -q -m A; git push -q origin HEAD:main
            [ $case = same ] || echo $case-B > file; [ $case != commit ] || git commit -q -a -m B; true"
        id=$(receipt 'r["id"]')
        waiting held
        check_match "$case: which commit it is" "^$id/[0-9]+ .*\"refs/heads/main\" to [0-9a-f]{40}$" "$output"
        main=$(grep -A1 "^$id/[0-9]" <<< "$output" | tail -1)
        [ $case = same ] && check "$case: held says so" '    "refs/heads/main": the same files as those that wait' "$main"
        [ $case = same ] || check "$case: held says which" '    "refs/heads/main": NOT the files that wait: "file"' "$main"
        waiting keep "$id"
        check "$case: keep does it" 0 "$status"
        check "$case: and says it too, first" "$main" "$(sed -n 2p <<< "$output")"
        check "$case: the files are those that waited" "$case-$([ $case = same ] && echo A || echo B)" "$(cat "$W/file")"
        check "$case: the server has what was pushed" "$case-A" "$(git -C "$WORKDIR/mix.git" show main:file)"
    done
    check "nothing else is left" "" "$(ls "$WORKDIR/state/velarx-agent" | grep "$id.files")"
}

@test "a push of two names for one commit is compared too" {
    local id
    repository names; sed -i '/^in_place/d' "$P"
    agent "$P" sh -c "export HOME=/tmp GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t
        echo built > .gitignore; echo A > file; git add .gitignore file; git commit -q -m A
        echo B > file; git commit -q -a -m B; echo x > built
        git push -q origin HEAD:main HEAD:refs/tags/v1 HEAD~1:refs/heads/other; true"
    id=$(receipt 'r["id"]')
    waiting held
    check_match "the branch has the files" '^    "refs/heads/main": the same files as those that wait$' "$output"
    check_match "the tag has them" '^    "refs/tags/v1": the same files as those that wait$' "$output"
    check_match "the other branch has not" '^    "refs/heads/other": NOT the files that wait: "file"$' "$output"
    waiting discard "$id"
    check "discard does it" 0 "$status"
}

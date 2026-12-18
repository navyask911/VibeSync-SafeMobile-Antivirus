#!/usr/bin/env python3
"""Privacy-preserving, debug-only method/call-graph DEX audit."""
from __future__ import annotations
import argparse, hashlib, json, re, sys, zipfile
from collections import Counter, defaultdict, deque
from pathlib import Path

SOURCE_PLAN_RUN=50075222629
SAMPLE_RE=re.compile(r"^(?:fdroid-b|malware-m)\d{4}$")
INVOKE_RE=re.compile(r"(L[^;\s,]+;)->([^\s(,]+)\(([^)]*)\)(\S+)")
REG_RE=re.compile(r"\b[vp]\d+\b")
CONST_STR_RE=re.compile(r'^\s*([vp]\d+)\s*,\s*("(?:\\.|[^"\\])*")')
CONST_CLS_RE=re.compile(r"^\s*([vp]\d+)\s*,\s*(L[^\s,]+;)")
LIFECYCLE={"<init>","<clinit>","onCreate","onStart","onResume","onPause","onStop","onDestroy","onRestart","onNewIntent","onActivityResult","onReceive","onBind","onUnbind","onRebind","onStartCommand","onAccessibilityEvent","onInterrupt","onServiceConnected","query","insert","update","delete","call","attachBaseContext","onCreateView"}

def fail(code): raise ValueError(code)
def sha_file(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""): h.update(block)
    return h.hexdigest()
def stable_id(value,prefix): return prefix+hashlib.sha256(value.encode()).hexdigest()[:20]
def norm_class(value):
    value=value.strip().strip('"')
    return value if value.startswith("L") and value.endswith(";") else "L"+value.replace(".","/").strip("/")+";"
def read_selected_ids(path):
    ids=[x.strip() for x in path.read_text(encoding="utf-8").splitlines() if x.strip() and not x.lstrip().startswith("#")]
    if len(ids) not in (27,300) or len(set(ids))!=len(ids) or any(not SAMPLE_RE.fullmatch(x) for x in ids): fail("selected_sample_id_contract_invalid")
    return ids
def parse_candidate_patterns(path):
    src=path.read_text(encoding="utf-8"); rules={}
    for m in re.finditer(r"(?s)\brule\s+([A-Za-z_]\w*)\s*\{(.*?)\}",src):
        body=m.group(2)
        if "strings:" not in body or "condition:" not in body: fail("candidate_rule_schema_invalid")
        section=body.split("strings:",1)[1].split("condition:",1)[0]; pats={}
        for p in re.finditer(r'(?m)^\s*(\$\w+)\s*=\s*"((?:\\.|[^"\\])+)"\s+ascii(?:\s+nocase)?\s*$',section):
            try: lit=json.loads('"'+p.group(2)+'"')
            except Exception: lit=p.group(2).replace(r'\"','"').replace(r'\\','\\')
            if p.group(1) in pats: fail("candidate_pattern_duplicate")
            pats[p.group(1)]=lit
        if pats:
            if m.group(1) in rules: fail("candidate_rule_duplicate")
            rules[m.group(1)]=pats
    expected={"Takopii_Overlay_Banker_DEX","Takopii_RAT_Composite_DEX","Takopii_DCL_Reflection_Indicator","Takopii_Dropper_Config_DEX"}
    if set(rules)!=expected: fail("candidate_rule_inventory_changed")
    return rules
def _pattern_hits(text,rules):
    found=[]
    for rid,patterns in rules.items():
        for pid,lit in patterns.items():
            if lit and (lit in text or pid in {"$credential_password","$credential_username"} and lit.lower() in text.lower()):
                found.append((rid,pid))
    return found
def _decode_const_string(output):
    m=CONST_STR_RE.match(output)
    if not m: return None
    reg,encoded=m.groups()
    try: return reg,json.loads(encoded)
    except Exception: return reg,encoded[1:-1]
def _decode_const_class(output):
    m=CONST_CLS_RE.match(output)
    return (m.group(1),m.group(2)) if m else None

def _api_category(owner,name):
    lo,mn=owner.lower(),name.lower()
    if "/audiorecord;" in lo and mn in ("<init>","startrecording","read"): return "capture_audio"
    if ("/cameramanager;" in lo and mn=="opencamera") or ("/cameradevice;" in lo and mn in ("createcapturesession","createcapturebuilder","capture","setrepeatingrequest")) or ("/hardware/camera;" in lo and mn in ("open","takepicture","startpreview")): return "capture_camera"
    if ("/mediaprojection;" in lo or "/displaymanager;" in lo) and mn=="createvirtualdisplay": return "capture_screen"

    if "/dexclassloader;" in lo and mn=="<init>": return "loader_constructor_dex_class_loader"
    if "/inmemorydexclassloader;" in lo and mn=="<init>": return "loader_constructor_in_memory_dex_class_loader"
    if "/pathclassloader;" in lo and mn=="<init>": return "loader_constructor_path_class_loader"
    if "/basedexclassloader;" in lo and mn=="<init>": return "loader_constructor_base_dex_class_loader"
    if "/dalvik/system/dexfile;" in lo and mn=="loaddex": return "loader_factory_dexfile"
    if "classloader;" in lo and mn=="loadclass": return "loader_load_class"
    if "ljava/io/file;" in lo and mn in ("<init>","getpath","getabsolutepath","getcanonicalpath","exists","canread","length"): return "loader_dex_path_io_candidate"
    if "landroid/content/context;" in lo and mn in ("getdir","getcodecachedir","getfilesdir","openfileinput"): return "loader_dex_path_io_candidate"

    if "ljava/lang/class;" in lo and mn in ("forname","getmethod","getdeclaredmethod"): return "reflection_lookup"
    if "ljava/lang/reflect/method;" in lo and mn=="invoke": return "reflection_invoke"

    if any(x in lo for x in ("/socket;","/datagramsocket;","/sslsocket;")):
        if mn in ("<init>","connect","getoutputstream"): return "network_socket_endpoint"
        if mn in ("send",): return "network_socket_sink"
    if "/socketoutputstream;" in lo and mn.startswith("write"): return "network_socket_sink"
    if "/httpurlconnection;" in lo or "/httpsurlconnection;" in lo:
        if mn=="setrequestmethod": return "network_http_request_config"
        if mn=="connect": return "network_http_endpoint"
        if mn=="getoutputstream": return "network_http_sink"
    if "/okhttp3/requestbody;" in lo and mn=="writeto": return "network_http_sink"
    if "/okhttp3/" in lo and mn in ("execute","enqueue","newwebsocket"): return "network_http_endpoint"
    if "/okio/" in lo and mn in ("write","writebyte","writeutf8","writeall"): return "network_socket_sink"
    if "websocket" in lo and mn=="connect": return "network_websocket_endpoint"
    if "websocket" in lo and mn in ("send","write"): return "network_websocket_sink"

    if any(x in lo for x in ("/accessibilityservice;","/accessibilityevent;","/accessibilitynodeinfo;")): return "accessibility_api"
    if "/clipboardmanager;" in lo and mn in ("getprimaryclip","gettext","hasprimaryclip"): return "clipboard_api"
    if "/locationmanager;" in lo and mn in ("getlastknownlocation","requestlocationupdates","getcurrentlocation"): return "location_api"
    if "fusedlocationproviderclient" in lo and mn in ("getlastlocation","getcurrentlocation","requestlocationupdates"): return "location_api"
    if "/windowmanager;" in lo and mn=="addview": return "overlay_api"
    if "/notificationlistenerservice;" in lo or "/notificationmanager;" in lo: return "notification_api"
    if any(x in lo for x in ("/inputmethodmanager;","/textwatcher;","/edittext;")): return "credential_input_api"
    if "/devicepolicymanager;" in lo or "/deviceadminreceiver;" in lo: return "device_admin_api"
    if "/packagemanager;" in lo and mn in ("getinstalledpackages","getinstalledapplications","getpackageinfo","getapplicationinfo","queryintentactivities","checkpermission"): return "package_introspection_api"
    if any(x in lo for x in ("/javax/crypto/","/java/security/messagedigest;","/java/security/signature;","/java/security/keystore;")): return "crypto_api"
    if ("/java/io/fileoutputstream;" in lo or "/java/io/randomaccessfile;" in lo) and mn in ("<init>","write","writebyte","writebytes","seek"): return "file_write_api"
    if "/sharedpreferences$editor;" in lo and mn in ("putstring","putboolean","commit","apply"): return "preferences_write_api"
    if ("/java/lang/runtime;" in lo and mn=="exec") or ("/processbuilder;" in lo and mn=="start"): return "process_execution_api"
    if "landroid/webkit/webview;" in lo: return "webview_api"
    return None

def _source_category(category):
    if category.startswith("capture_"): return "capture"
    if category=="accessibility_api": return "accessibility"
    if category=="clipboard_api": return "clipboard"
    if category=="location_api": return "location"
    if category in ("credential_input_api","notification_api","package_introspection_api","device_admin_api"): return "other"
    return None

def _sink_category(category):
    if category in ("network_http_sink","network_library_sink"): return "http_request_body"
    if category in ("network_socket_sink","network_websocket_sink"): return "socket_write"
    if category=="file_write_api": return "file_write"
    if category=="process_execution_api": return "process_exec"
    if category in ("network_socket_endpoint","network_http_endpoint","network_http_request_config","network_websocket_endpoint"): return "config_endpoint"
    return None

def _component_descriptors(apk,package_name):
    result=set()
    for accessor in ("get_application","get_activities","get_services","get_receivers","get_providers"):
        try: values=getattr(apk,accessor)()
        except Exception: values=None
        names=[values] if isinstance(values,str) else (values or [])
        for raw in names:
            if not isinstance(raw,str) or not raw: continue
            name=raw.strip()
            if name.startswith("L") and name.endswith(";"): result.add(name); continue
            if name.startswith("."): name=package_name+name
            elif "." not in name and package_name: name=package_name+"."+name
            result.add(norm_class(name))
    return result
def _bounded_paths(graph,starts,ends,limit=16):
    out=[]
    endset=set(ends)
    if not endset or not starts:
        return out
    reverse=defaultdict(set)
    for node,targets in graph.items():
        for target in targets:
            reverse[target].add(node)
    can_reach=set(endset)
    q=deque(sorted(endset))
    while q:
        node=q.popleft()
        for parent in sorted(reverse.get(node,())):
            if parent not in can_reach:
                can_reach.add(parent)
                q.append(parent)
    for start in sorted(set(starts)&can_reach):
        if len(out)>=limit:
            break
        q=deque([(start,[start])])
        seen={start}
        while q:
            node,path=q.popleft()
            if node in endset:
                out.append(path)
                break
            for nxt in sorted(graph.get(node,())):
                if nxt in can_reach and nxt not in seen:
                    seen.add(nxt)
                    q.append((nxt,path+[nxt]))
    return out

def _normalize_records(records,package_name,components,string_pool_presence,native_present,defined_class_descriptors=None,dex_count=None,parser_error_count=0):
    bykey={r["key"]:r for r in records}
    graph={k:set() for k in bykey}
    for r in records:
        graph[r["key"]].update(t for t in r.get("calls",()) if t in bykey)
    roots={r["key"] for r in records if r["class_desc"] in components and r["method_name"] in LIFECYCLE}
    reachable=set(roots)
    q=deque(sorted(roots))
    while q:
        cur=q.popleft()
        for nxt in sorted(graph[cur]):
            if nxt not in reachable:
                reachable.add(nxt)
                q.append(nxt)
    prefix="L"+(package_name or "").replace(".","/").rstrip("/")+"/"
    classes=defined_class_descriptors or {r["class_desc"] for r in records}
    class_ids={x:stable_id(x,"c_") for x in classes}
    method_ids={k:stable_id(k,"m_") for k in bykey}

    def owner_category(desc):
        if not isinstance(desc,str) or not desc.startswith("L") or not desc.endswith(";"):
            return "unknown"
        if prefix!="L/" and desc.startswith(prefix):
            return "app"
        low=desc.lower()
        if low.startswith(("Ljava/".lower(),"Ljavax/".lower(),"Landroid/".lower(),"Ldalvik/".lower(),"Ljdk/".lower(),"Lsun/".lower())):
            return "platform"
        return "library"

    def reachability(r):
        is_reachable=r["key"] in reachable
        if is_reachable:
            state="reachable"
        elif not roots:
            state="unknown"
        else:
            state="unreachable"
        reasons=[]
        if not roots:
            reasons.append("missing_root")
        if r.get("unresolved_internal_invoke_count",0):
            reasons.append("unresolved_invoke")
        if any(x in r.get("invoke_kinds",set()) for x in ("invoke-virtual","invoke-interface","invoke-polymorphic","invoke-custom")):
            reasons.append("virtual_interface_dispatch")
        if r.get("native_method",False):
            reasons.append("native_boundary")
        cats={x.get("category","") for x in r.get("api_sites",[])}
        if any(x.startswith("loader_") for x in cats):
            reasons.append("runtime_loading")
        if any(x.startswith("reflection_") for x in cats):
            reasons.append("reflection")
        if state=="unreachable" and not reasons:
            reasons.append("not_reached_from_known_roots")
        return state,sorted(set(reasons))

    refs=[]
    sites=[]
    loader_sites=[]
    reflection_sites=[]
    source_nodes=defaultdict(set)
    sink_nodes=defaultdict(set)
    legacy_capture_nodes=defaultdict(set)
    legacy_network_nodes=defaultdict(set)
    method_telemetry=[]
    categories=Counter()

    rel={
        "reachable_app_code":"direct_reachable_app_code",
        "reachable_bundled_library_code":"transitive_reachable_bundled_library_code",
        "reachable_platform_code":"reachable_platform_code",
        "reachable_unknown_ownership_code":"reachable_unknown_ownership",
        "unknown_reachability_ownership":"unknown_reachability",
        "unreachable_app_code_from_manifest_roots":"unreachable_app_code",
        "unreached_bundled_library_code":"unreachable_bundled_library_code",
        "unreached_platform_code":"unreachable_platform_code",
        "unreachable_unknown_ownership":"unreachable_unknown_ownership",
    }
    for r in records:
        key=r["key"]
        cid=class_ids.get(r["class_desc"],stable_id(r["class_desc"],"c_"))
        mid=method_ids[key]
        own=owner_category(r["class_desc"])
        state,reasons=reachability(r)
        if state=="reachable":
            role={"app":"reachable_app_code","library":"reachable_bundled_library_code","platform":"reachable_platform_code","unknown":"reachable_unknown_ownership_code"}[own]
        elif state=="unknown":
            role="unknown_reachability_ownership"
        else:
            role={"app":"unreachable_app_code_from_manifest_roots","library":"unreached_bundled_library_code","platform":"unreached_platform_code","unknown":"unreachable_unknown_ownership"}[own]
        for rid,pid,kind in r.get("pattern_refs",set()):
            refs.append({
                "rule_id":rid,"pattern_id":pid,"reference_kind":kind,
                "class_id":cid,"owner_id":stable_id(r["class_desc"],"o_"),
                "method_id":mid,"ownership_category":own,
                "namespace_role":own+"_namespace",
                "reachability":role,"reachability_state":state,
                "reachability_reasons":reasons,
                "reference_relationship":rel[role],"dex_index":r["dex_index"],
            })
        unique={(x["category"],x["owner"],x["target"]):x for x in r.get("api_sites",[])}
        method_api_categories=[]
        for cat,owner,target in sorted(unique):
            target_ownership=owner_category(owner)
            src=_source_category(cat)
            sink=_sink_category(cat)
            confidence=("bounded_reflection_candidate_not_runtime_proof"
                        if cat=="reflection_resolved_target_candidate"
                        else "direct_dex_invoke_with_heuristic_api_mapping")
            item={
                "api_category":cat,
                "caller_owner_id":stable_id(r["class_desc"],"o_"),
                "caller_class_id":cid,"caller_method_id":mid,
                "caller_ownership_category":own,
                "target_owner_id":stable_id(owner,"o_") if owner else None,
                "target_class_id":stable_id(owner,"c_") if owner else None,
                "target_method_id":stable_id(target,"t_"),
                "target_ownership_category":target_ownership if owner else "unknown",
                "reachability_state":state,"reachability_reasons":reasons,
                "source_category":src,"sink_category":sink,
                "resolution_confidence":confidence,
                "dex_index":r["dex_index"],
            }
            sites.append(item)
            categories[cat]+=1
            method_api_categories.append(cat)
            if src and own=="app" and state=="reachable":
                source_nodes[src].add(key)
            if sink and sink!="config_endpoint" and own=="app" and state=="reachable":
                sink_nodes[sink].add(key)
            if src=="capture" and state=="reachable":
                legacy_capture_nodes[src].add(key)
            if sink in ("http_request_body","socket_write") and state=="reachable":
                legacy_network_nodes[sink].add(key)
            if cat.startswith("loader_"):
                loader_sites.append(item)
            if cat.startswith("reflection_"):
                reflection_sites.append(item)
        interesting=bool(unique or r.get("pattern_refs") or r.get("native_method"))
        if interesting:
            method_telemetry.append({
                "owner_id":stable_id(r["class_desc"],"o_"),
                "method_id":mid,
                "ownership_category":own,
                "reachability_state":state,
                "reachability_reasons":reasons,
                "api_categories":sorted(set(method_api_categories)),
                "candidate_pattern_reference_count":len(r.get("pattern_refs",set())),
                "unresolved_internal_invoke_count":r.get("unresolved_internal_invoke_count",0),
                "external_invoke_target_count":r.get("external_invoke_target_count",0),
                "dispatch_kinds":sorted(r.get("invoke_kinds",set())),
                "native_method":bool(r.get("native_method",False)),
            })

    source_to_sink_paths=[]
    for source_category,nodes in sorted(source_nodes.items()):
        for sink_category,ends in sorted(sink_nodes.items()):
            for path in _bounded_paths(graph,sorted(nodes),sorted(ends),limit=64):
                ids=[method_ids[x] for x in path]
                source_to_sink_paths.append({
                    "source_category":source_category,
                    "sink_category":sink_category,
                    "relationship":"same_method_direct" if len(ids)==1 else "one_call_edge" if len(ids)==2 else "transitive_call_path",
                    "path_method_ids":ids,
                    "resolution_confidence":"static_internal_callgraph_reachability_not_dataflow",
                })
    capture_to_network_paths=[]
    for source_category,nodes in sorted(legacy_capture_nodes.items()):
        for sink_category,ends in sorted(legacy_network_nodes.items()):
            for path in _bounded_paths(graph,sorted(nodes),sorted(ends),limit=64):
                ids=[method_ids[x] for x in path]
                capture_to_network_paths.append({
                    "capture_category":source_category,
                    "network_category":sink_category,
                    "relationship":"same_method_direct" if len(ids)==1 else "one_call_edge" if len(ids)==2 else "transitive_call_path",
                    "path_method_ids":ids,
                    "caller_callee_method_edges":[{"caller_method_id":ids[i],"callee_method_id":ids[i+1]} for i in range(len(ids)-1)],
                    "resolution_confidence":"static_internal_callgraph_reachability_not_dataflow",
                })

    candidate_pattern_ids={(x["rule_id"],x["pattern_id"]) for x in refs}
    pool=[{"rule_id":r,"pattern_id":p,"present_only_in_dex_string_pool":(r,p) not in candidate_pattern_ids}
          for r,p in sorted(string_pool_presence)]
    loader_constructors={
        "loader_constructor_dex_class_loader",
        "loader_constructor_in_memory_dex_class_loader",
        "loader_constructor_path_class_loader",
        "loader_constructor_base_dex_class_loader",
    }
    loader_factories={"loader_factory_dexfile"}
    loader_creation_nodes={
        x["caller_method_id"] for x in loader_sites
        if x["api_category"] in loader_constructors|loader_factories
        and x["caller_ownership_category"]=="app" and x["reachability_state"]=="reachable"
    }
    loader_path_io_count=sum(x["api_category"]=="loader_dex_path_io_candidate" for x in loader_sites)
    loader_use_nodes={
        x["caller_method_id"] for x in loader_sites
        if x["api_category"]=="loader_load_class"
        and x["caller_ownership_category"]=="app" and x["reachability_state"]=="reachable"
    }
    reflection_invoke_nodes={
        x["caller_method_id"] for x in reflection_sites
        if x["api_category"]=="reflection_invoke"
        and x["caller_ownership_category"]=="app" and x["reachability_state"]=="reachable"
    }
    dynamic_use_nodes=loader_use_nodes|reflection_invoke_nodes
    linked_paths=_bounded_paths(
        graph,
        [k for k in bykey if method_ids[k] in loader_creation_nodes],
        [k for k in bykey if method_ids[k] in dynamic_use_nodes],
        limit=32,
    ) if loader_creation_nodes and dynamic_use_nodes else []
    loader_reflection_linked=bool(linked_paths)
    resolved_reflection_count=sum(x["api_category"]=="reflection_resolved_target_candidate" for x in reflection_sites)
    reflection_invoke_count=sum(x["api_category"]=="reflection_invoke" for x in reflection_sites)
    reachable_source_present=bool(source_nodes)
    reachable_sink_present=bool(sink_nodes)
    conditions={
        "whole_dex_string_candidate":bool(candidate_pattern_ids or string_pool_presence),
        "reachability_filtered_api_match":reachable_source_present and reachable_sink_present,
        "loader_reflection_motif":loader_reflection_linked,
        "source_to_sink_chain":bool(source_to_sink_paths),
    }
    internal_edges=sum(len(v) for v in graph.values())
    unresolved_internal=sum(r.get("unresolved_internal_invoke_count",0) for r in records)
    external_targets=sum(r.get("external_invoke_target_count",0) for r in records)
    unknown_methods=sum(1 for r in records if reachability(r)[0]=="unknown")
    native_methods=sum(1 for r in records if r.get("native_method",False))
    reflection_count=sum(x["api_category"] in ("reflection_lookup","reflection_invoke","reflection_resolved_target_candidate") for x in reflection_sites)
    metrics={
        "dex_count":dex_count if dex_count is not None else len({x["dex_index"] for x in records}),
        "class_count":len(classes),
        "defined_method_count":len(records),
        "concrete_method_count":sum(x["has_code"] for x in records),
        "internal_call_edge_count":internal_edges,
        "unresolved_internal_invoke_edge_count":unresolved_internal,
        "external_invoke_target_count":external_targets,
        "reflection_site_count":reflection_count,
        "native_method_count":native_methods,
        "instruction_parse_error_count":parser_error_count,
        "parser_completeness":"complete" if parser_error_count==0 else "partial",
        "manifest_entrypoint_root_count":len(roots),
        "manifest_reachable_method_count":len(reachable),
        "unknown_reachability_method_count":unknown_methods,
        "app_namespace_class_count":sum(owner_category(x)=="app" for x in classes),
        "bundled_non_app_namespace_class_count":sum(owner_category(x)=="library" for x in classes),
        "platform_class_count":sum(owner_category(x)=="platform" for x in classes),
        "native_library_present":native_present,
        "candidate_indicator_reference_count":len(refs),
        "zero_candidate_indicator_sample":not candidate_pattern_ids and not string_pool_presence,
        "api_category_counts":dict(sorted(categories.items())),
        "unreachable_method_count":len(set(bykey)-reachable),
    }
    dynamic_loading={
        "constructor_invocation_count":sum(x["api_category"] in loader_constructors for x in loader_sites),
        "factory_invocation_count":sum(x["api_category"] in loader_factories for x in loader_sites),
        "dex_path_creation_retrieval_site_count":loader_path_io_count,
        "load_class_site_count":sum(x["api_category"]=="loader_load_class" for x in loader_sites),
        "reflection_lookup_site_count":sum(x["api_category"]=="reflection_lookup" for x in reflection_sites),
        "reflection_invoke_site_count":reflection_invoke_count,
        "resolved_reflection_target_count":resolved_reflection_count,
        "unresolved_reflection_case_count":max(0,reflection_invoke_count-resolved_reflection_count),
        "loader_reflection_linked_motif":loader_reflection_linked,
        "loader_reflection_linked_path_count":len(linked_paths),
        "loader_sites":sorted(loader_sites,key=lambda x:(x["api_category"],x["caller_method_id"])),
        "reflection_sites":sorted(reflection_sites,key=lambda x:(x["api_category"],x["caller_method_id"])),
    }
    return {
        "metrics":metrics,
        "sample_group_id":stable_id(package_name,"g_") if package_name else None,
        "pattern_references":sorted(refs,key=lambda x:(x["rule_id"],x["pattern_id"],x["dex_index"],x["class_id"],x["method_id"],x["reference_kind"])),
        "dex_string_pool_only_patterns":pool,
        "api_sites":sorted(sites,key=lambda x:(x["api_category"],x["caller_method_id"],x["target_method_id"])),
        "method_telemetry":sorted(method_telemetry,key=lambda x:(x["owner_id"],x["method_id"])),
        "capture_to_network_paths":sorted(capture_to_network_paths,key=lambda x:(x["capture_category"],x["network_category"],x["path_method_ids"])),
        "source_to_sink_paths":sorted(source_to_sink_paths,key=lambda x:(x["source_category"],x["sink_category"],x["path_method_ids"])),
        "condition_evidence":conditions,
        "dynamic_loading":dynamic_loading,
        "limitations":[
            "call_graph_uses_static_invoke_targets_only",
            "manifest_entrypoint_roots_are_approximate_framework_callbacks",
            "reflection_and_dynamic_dispatch_edges_may_be_missing",
            "register_tracking_covers_literal_string_and_class_register_moves_only",
            "source_to_sink_paths_are_call_graph_reachability_not_taint_proof",
            "native_jni_and_runtime_loaded_code_are_not_disassembled",
            "bundled_non_app_namespace_does_not_prove_third_party_origin",
            "unreached_code_may_be_reflection_or_framework_entrypoint_reachable",
            "loader_reflection_motif_requires_a_static_path_between_observed_sites",
        ],
    }

def _parse_apk(apk_path,rules):
    from androguard.core.apk import APK
    from androguard.core.dex import DEX
    apk=APK(str(apk_path)); names=list(apk.get_dex_names())
    if not apk.is_valid_APK() or not names: fail("apk_or_dex_invalid")
    package=apk.get_package() or ""; components=_component_descriptors(apk,package)
    records=[]; defined=set(); pool=set(); instruction_parse_errors=0
    with zipfile.ZipFile(apk_path) as z: native=any(x.filename.startswith("lib/") and x.filename.endswith(".so") for x in z.infolist())
    for dx,dxname in enumerate(names):
        dex=DEX(apk.get_file(dxname),using_api=apk.get_target_sdk_version())
        try:
            for item in dex.get_strings():
                value=item.get_value() if hasattr(item,"get_value") else str(item)
                for rid,pats in rules.items():
                    for pid,lit in pats.items():
                        if lit and (lit in value or pid in {"$credential_password","$credential_username"} and lit.lower() in value.lower()): pool.add((rid,pid))
        except Exception: pass
        for cls in dex.get_classes():
            desc=cls.get_name(); defined.add(desc)
            for meth in cls.get_methods():
                name,mdesc=meth.get_name(),meth.get_descriptor(); key=desc+"->"+name+mdesc
                row={"key":key,"class_desc":desc,"method_name":name,"dex_index":dx,"calls":set(),"pattern_refs":set(),"api_sites":[],"has_code":False,"native_method":False,"invoke_kinds":set(),"unresolved_internal_invoke_count":0,"external_invoke_target_count":0}
                try:
                    insns=list(meth.get_instructions() or [])
                except Exception:
                    insns=[]; instruction_parse_errors+=1; row["instruction_parse_error"]=True
                try: row["native_method"]=bool(int(meth.get_access_flags()) & 0x100)
                except Exception: row["native_method"]="native" in str(getattr(meth,"get_access_flags_string",lambda:"")()).lower()
                row["has_code"]=bool(insns); rstr={}; rcls={}; rmethod={}; pending_class=None; pending_method=None
                for ins in insns:
                    op=ins.get_name() or ""; out=ins.get_output() or ""
                    if not op.startswith("move-result-object"): pending_class=None; pending_method=None
                    cs=_decode_const_string(out) if op.startswith("const-string") else None
                    cc=_decode_const_class(out) if op=="const-class" else None
                    if cs: rstr[cs[0]]=cs[1]
                    if cc: rcls[cc[0]]=cc[1]
                    if op.startswith(("move-object","move ")):
                        regs=REG_RE.findall(out)
                        if len(regs)>=2:
                            d,s=regs[:2]
                            if s in rstr: rstr[d]=rstr[s]
                            if s in rcls: rcls[d]=rcls[s]
                            if s in rmethod: rmethod[d]=rmethod[s]
                    probe=cs[1] if cs else out
                    for rid,pid in _pattern_hits(probe,rules):
                        kind="constant_string" if cs else "invoke_reference" if op.startswith("invoke-") else "class_type_reference" if op in ("new-instance","const-class","check-cast","instance-of") else "other_instruction_reference"
                        row["pattern_refs"].add((rid,pid,kind))
                    if not op.startswith("invoke-"):
                        if op.startswith("move-result-object"):
                            regs=REG_RE.findall(out)
                            if regs and pending_class: rcls[regs[0]]=pending_class
                            if regs and pending_method: rmethod[regs[0]]=pending_method
                            pending_class=pending_method=None
                        continue
                    m=INVOKE_RE.search(out)
                    if not m: continue
                    owner,mn,args,ret=m.groups(); regs=REG_RE.findall(out[:m.start()])
                    row["invoke_kinds"].add(op)
                    target=owner+"->"+mn+"("+args+")"+ret; row["calls"].add(target)
                    cat=_api_category(owner,mn)
                    if cat: row["api_sites"].append({"category":cat,"owner":owner,"target":target})
                    if owner=="Ljava/lang/Class;" and mn=="forName" and regs:
                        val=rstr.get(regs[0])
                        if val: pending_class=norm_class(val)
                    elif owner=="Ljava/lang/Class;" and mn in ("getDeclaredMethod","getMethod"):
                        cl=rcls.get(regs[0],"") if regs else ""; mv=rstr.get(regs[1],"") if len(regs)>1 else ""
                        if cl and mv: pending_method=cl+"->"+mv
                    elif "classloader;" in owner.lower() and mn=="loadClass":
                        val=rstr.get(regs[1],"") if len(regs)>1 else ""
                        if val: pending_class=norm_class(val)
                    elif owner=="Ljava/lang/reflect/Method;" and mn=="invoke" and regs and regs[0] in rmethod:
                        row["api_sites"].append({"category":"reflection_target_invoke","owner":"","target":rmethod[regs[0]]})
                records.append(row)
        del dex
    keys={x["key"] for x in records}
    class_names={x["class_desc"] for x in records}
    for row in records:
        raw_targets=set(row["calls"])
        internal_missing={x for x in raw_targets if x.split("->",1)[0] in class_names and x not in keys}
        external={x for x in raw_targets if x.split("->",1)[0] not in class_names}
        row["unresolved_internal_invoke_count"]=len(internal_missing)
        row["external_invoke_target_count"]=len(external)
        row["calls"]={x for x in raw_targets if x in keys}
    byclass=defaultdict(list)
    for row in records: byclass[row["class_desc"]].append(row)
    for row in records:
        updated=[]
        for site in row["api_sites"]:
            if site["category"]=="reflection_target_invoke":
                owner,_,mn=site["target"].partition("->")
                for target in [x for x in byclass.get(owner,[]) if x["method_name"]==mn][:8]:
                    updated.append({"category":"reflection_resolved_target_candidate","owner":target["class_desc"],"target":target["key"]})
            else: updated.append(site)
        row["api_sites"]=updated
    return _normalize_records(records,package,components,pool,native,defined,len(names),instruction_parse_errors)
def privacy_check_markdown(markdown,patterns):
    """Allow approved $pattern_id labels while rejecting their raw literals."""
    safe_text=markdown
    for pattern_ids in patterns.values():
        for pattern_id in sorted(pattern_ids,key=len,reverse=True):
            safe_text=safe_text.replace(pattern_id,"<approved-pattern-id>")
    for values in patterns.values():
        for literal in values.values():
            if literal and literal in safe_text:
                fail("privacy_raw_candidate_literal_in_markdown")

def privacy_check(value,forbidden_literals=(),field_name=""):
    keys={"apk_path","dex_path","sha256","apk_sha256","hash","url","path","package_name","package_id","class_name","method_name","descriptor","raw_string","raw_dex","apk_bytes","signer","certificate","user_data","literal","source_url","dex_entry_name"}
    if isinstance(value,dict):
        for k,v in value.items():
            if k.lower() in keys or "sha256" in k.lower(): fail("privacy_forbidden_field")
            privacy_check(v,forbidden_literals,k)
    elif isinstance(value,list):
        for x in value: privacy_check(x,forbidden_literals,field_name)
    elif isinstance(value,str):
        if re.search(r"(?i)https?://|wss?://|[0-9a-f]{64}|L[a-zA-Z0-9_/$]+;->|(?:com|org|net)\.[A-Za-z0-9_.]{4,}",value): fail("privacy_sensitive_value_detected")
        # Approved pattern IDs are schema identifiers, not exported literals.
        if field_name != "pattern_id" and any(lit and lit in value for lit in forbidden_literals):
            fail("privacy_raw_candidate_literal_detected")
def _failed_profile(sample_id,error_category):
    return {
        "analysis_status":"FAILED",
        "analysis_error_category":error_category,
        "sample_group_id":stable_id(sample_id,"g_"),
        "metrics":{
            "dex_count":0,"class_count":0,"defined_method_count":0,
            "concrete_method_count":0,"internal_call_edge_count":0,
            "unresolved_internal_invoke_edge_count":0,"external_invoke_target_count":0,
            "reflection_site_count":0,"native_method_count":0,
            "instruction_parse_error_count":0,"parser_completeness":"failed",
            "manifest_entrypoint_root_count":0,"manifest_reachable_method_count":0,
            "unknown_reachability_method_count":0,"app_namespace_class_count":0,
            "bundled_non_app_namespace_class_count":0,"platform_class_count":0,
            "native_library_present":False,"candidate_indicator_reference_count":0,
            "zero_candidate_indicator_sample":False,"api_category_counts":{},
            "unreachable_method_count":0,
        },
        "condition_evidence":{
            "whole_dex_string_candidate":None,
            "reachability_filtered_api_match":None,
            "loader_reflection_motif":None,
            "source_to_sink_chain":None,
        },
        "pattern_references":[],"dex_string_pool_only_patterns":[],
        "api_sites":[],"method_telemetry":[],"capture_to_network_paths":[],
        "source_to_sink_paths":[],
        "dynamic_loading":{
            "constructor_invocation_count":0,"factory_invocation_count":0,
            "dex_path_creation_retrieval_site_count":0,"load_class_site_count":0,
            "reflection_lookup_site_count":0,"reflection_invoke_site_count":0,
            "resolved_reflection_target_count":0,"unresolved_reflection_case_count":0,
            "loader_reflection_linked_motif":False,"loader_reflection_linked_path_count":0,
            "loader_sites":[],"reflection_sites":[],
        },
        "limitations":["analysis_failed_for_sample"],
    }

def _condition_aggregate(rows,condition):
    total=len(rows)
    complete=[x for x in rows if x.get("analysis_status")=="COMPLETE"]
    features=[x for x in rows if x.get("android_status")=="FEATURES"]
    benign=[x for x in features if x.get("label")=="benign"]
    malicious=[x for x in features if x.get("label")=="malicious"]
    fp=sum(x.get("condition_evidence",{}).get(condition) is True for x in benign if x.get("analysis_status")=="COMPLETE")
    tp=sum(x.get("condition_evidence",{}).get(condition) is True for x in malicious if x.get("analysis_status")=="COMPLETE")
    unresolved_rows=[]
    unknown_rows=[]
    for x in rows:
        m=x.get("metrics",{})
        d=x.get("dynamic_loading",{})
        unresolved=(x.get("analysis_status")!="COMPLETE"
                    or m.get("unresolved_internal_invoke_edge_count",0)>0
                    or d.get("unresolved_reflection_case_count",0)>0)
        unknown=(m.get("unknown_reachability_method_count",0)>0
                 or m.get("manifest_entrypoint_root_count",0)==0)
        if unresolved: unresolved_rows.append(x)
        if unknown: unknown_rows.append(x)
    return {
        "FP":fp,
        "benign_FPR":fp/len(benign) if benign else None,
        "benign_FEATURES_denominator":len(benign),
        "TP":tp,
        "malicious_TPR":tp/len(malicious) if malicious else None,
        "malicious_FEATURES_denominator":len(malicious),
        "coverage":len(complete)/total if total else None,
        "analysis_complete_count":len(complete),
        "analysis_total_count":total,
        "unresolved":{
            "sample_count":len(unresolved_rows),
            "rate":len(unresolved_rows)/total if total else None,
            "unknown_reachability_sample_count":len(unknown_rows),
            "unknown_reachability_rate":len(unknown_rows)/total if total else None,
        },
    }

def _evaluation_report(samples):
    groups={}
    for row in samples:
        group=row.get("sample_group_id") or stable_id(row["sample_id"],"g_")
        bucket=int(hashlib.sha256(("a34-fixed-heldout-v1:"+group).encode()).hexdigest()[:8],16)%5
        split="held_out_validation" if bucket==0 else "development"
        prior=groups.setdefault(group,split)
        if prior!=split: fail("package_group_split_leakage")
        row["evaluation_split"]=split
    feature_rows=[x for x in samples if x["android_status"]=="FEATURES"]
    dev=[x for x in samples if x["evaluation_split"]=="development"]
    val=[x for x in samples if x["evaluation_split"]=="held_out_validation"]
    conditions=("whole_dex_string_candidate","reachability_filtered_api_match","loader_reflection_motif","source_to_sink_chain")
    per_condition={}
    for condition in conditions:
        per_condition[condition]={
            "all_300":_condition_aggregate(samples,condition),
            "development":_condition_aggregate(dev,condition),
            "held_out_validation":_condition_aggregate(val,condition),
        }
    unscannable=[x for x in samples if x["android_status"]=="UNSCANNABLE"]
    unscannable_summary={
        "sample_count":len(unscannable),
        "label_counts":dict(Counter(x["label"] for x in unscannable)),
        "analysis_status_counts":dict(Counter(x["analysis_status"] for x in unscannable)),
        "condition_match_counts":{
            condition:{
                "benign":sum(x.get("condition_evidence",{}).get(condition) is True for x in unscannable if x["label"]=="benign" and x["analysis_status"]=="COMPLETE"),
                "malicious":sum(x.get("condition_evidence",{}).get(condition) is True for x in unscannable if x["label"]=="malicious" and x["analysis_status"]=="COMPLETE"),
                "not_scored":sum(x["analysis_status"]!="COMPLETE" for x in unscannable),
            } for condition in conditions
        },
    }
    return {
        "condition_definitions":{
            "whole_dex_string_candidate":"At least one approved candidate-rule literal is present in a DEX string pool or method instruction; this is a broad diagnostic baseline, not full YARA rule-condition emulation.",
            "reachability_filtered_api_match":"At least one reachable app-owned sensitive-source API site and one reachable app-owned data-bearing sink site occur in the sample; no source-to-sink path is required.",
            "loader_reflection_motif":"A reachable app-owned loader constructor/factory invocation has a static internal call-graph path to a reachable app-owned loadClass or reflection-invoke site.",
            "source_to_sink_chain":"A reachable app-owned sensitive-source method has a static internal invoke-graph path to a reachable app-owned HTTP/socket/file/process sink method; this is not taint or payload-transfer proof.",
        },
        "per_condition_results":per_condition,
        "development_validation_split":{
            "policy":"Deterministic 80/20 group split using SHA-256 of an ephemeral manifest-package-derived group hash; all APKs sharing a package hash stay in one split. No conditions or thresholds are tuned on this cohort.",
            "group_count":len(groups),
            "development_sample_count":len(dev),
            "held_out_validation_sample_count":len(val),
            "development_label_counts":dict(Counter(x["label"] for x in dev)),
            "held_out_validation_label_counts":dict(Counter(x["label"] for x in val)),
            "development_status_counts":dict(Counter(x["android_status"] for x in dev)),
            "held_out_validation_status_counts":dict(Counter(x["android_status"] for x in val)),
            "threshold_tuning_performed":False,
            "held_out_validation_used_for_tuning":False,
            "group_key_exported":"hashed_only",
        },
        "unscannable_subgroup_summary":unscannable_summary,
        "coverage_summary":{
            "all_300_analysis_status_counts":dict(Counter(x["analysis_status"] for x in samples)),
            "all_300_android_status_counts":dict(Counter(x["android_status"] for x in samples)),
            "all_300_label_counts":dict(Counter(x["label"] for x in samples)),
            "features_analysis_status_counts":dict(Counter(x["analysis_status"] for x in feature_rows)),
            "unscannable_analysis_status_counts":dict(Counter(x["analysis_status"] for x in unscannable)),
        },
    }

def audit(args):
    if args.source_plan_run_id!=SOURCE_PLAN_RUN: fail("unexpected_source_plan_run_id")
    plan=json.loads(args.plan_json.read_text(encoding="utf-8"))
    rows=plan.get("samples") if isinstance(plan,dict) else None
    if not isinstance(rows,list) or len(rows)!=300: fail("pinned_plan_must_contain_300_samples")
    byid={x["sample_id"]:x for x in rows}
    if len(byid)!=300 or Counter(x.get("label") for x in rows)!={"benign":200,"malicious":100}:
        fail("pinned_plan_inventory_invalid")
    ids=read_selected_ids(args.sample_ids_file)
    expected_labels={"benign":6,"malicious":21} if len(ids)==27 else {"benign":200,"malicious":100}
    counts=Counter(byid[x]["label"] for x in ids if x in byid)
    if dict(counts)!=expected_labels or any(x not in byid for x in ids):
        fail("selected_cohort_plan_mismatch")
    doc=json.loads(args.android_status_json.read_text(encoding="utf-8"))
    status={}
    for row in doc.get("samples",[]):
        if row.get("sample_id") in ids:
            if row.get("android_status") not in ("FEATURES","UNSCANNABLE"):
                fail("android_status_entry_invalid")
            status[row["sample_id"]]=row["android_status"]
    if set(status)!=set(ids): fail("android_status_selected_inventory_mismatch")
    if len(ids)==300:
        total_status=Counter(status.values())
        status_by_label={label:dict(Counter(status[sid] for sid in ids if byid[sid]["label"]==label))
                         for label in ("benign","malicious")}
        if total_status!={"FEATURES":204,"UNSCANNABLE":96} or status_by_label!={"benign":{"FEATURES":112,"UNSCANNABLE":88},"malicious":{"FEATURES":92,"UNSCANNABLE":8}}:
            fail("pinned_full_benchmark_status_counts_changed")
    patterns=parse_candidate_patterns(args.rules_source)
    samples=[]
    for sample in ids:
        source=byid[sample]
        apk=args.apk_root/(sample+".apk")
        if apk.is_symlink() or not apk.is_file():
            profile=_failed_profile(sample,"selected_apk_missing_or_symlink")
        elif sha_file(apk)!=str(source.get("sha256","")).lower():
            fail("pinned_apk_digest_mismatch")
        else:
            try:
                profile=_parse_apk(apk,patterns)
                profile["analysis_status"]="COMPLETE" if profile["metrics"]["parser_completeness"]=="complete" else "PARTIAL"
            except Exception as exc:
                profile=_failed_profile(sample,type(exc).__name__)
        samples.append({
            "sample_id":sample,
            "label":source["label"],
            "android_status":status[sample],
            **profile,
        })
    samples=sorted(samples,key=lambda x:x["sample_id"])
    evaluation=_evaluation_report(samples) if len(samples)==300 else None
    label_counts=dict(counts)
    status_counts=dict(Counter(x["android_status"] for x in samples))
    analysis_counts=dict(Counter(x["analysis_status"] for x in samples))
    payload={
        "schema_version":"2.0",
        "source_plan_run_id":args.source_plan_run_id,
        "diagnostic_run_id":args.diagnostic_run_id,
        "selected_sample_count":len(samples),
        "label_counts":label_counts,
        "android_status_counts":status_counts,
        "analysis_status_counts":analysis_counts,
        "cohort":{
            "total":len(samples),
            "benign_features":sum(x["label"]=="benign" and x["android_status"]=="FEATURES" for x in samples),
            "malicious_features":sum(x["label"]=="malicious" and x["android_status"]=="FEATURES" for x in samples),
            "benign_unscannable":sum(x["label"]=="benign" and x["android_status"]=="UNSCANNABLE" for x in samples),
            "malicious_unscannable":sum(x["label"]=="malicious" and x["android_status"]=="UNSCANNABLE" for x in samples),
        },
        "evaluation":evaluation,
        "privacy":{
            "apk_uploaded":False,"raw_dex_uploaded":False,"apk_hashes_exported":False,
            "package_identifiers_exported":False,"raw_class_or_method_names_exported":False,
            "raw_literals_exported":False,"paths_exported":False,"signer_details_exported":False,
            "user_data_collected":False,"apk_installed_or_executed":False,
            "analysis_network_access":False,"package_group_keys_exported_raw":False,
            "held_out_used_for_tuning":False,
        },
        "samples":samples,
    }
    literals=[v for x in patterns.values() for v in x.values()]
    privacy_check(payload,literals)
    args.output_json.parent.mkdir(parents=True,exist_ok=True)
    args.output_json.write_text(json.dumps(payload,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    lines=[
        "# Expanded 300-sample method-level DEX structural audit","",
        f"- Source benchmark plan run: {args.source_plan_run_id}",
        f"- Diagnostic run: {args.diagnostic_run_id}",
        f"- Cohort: {len(samples)} samples; labels={label_counts}; Android status={status_counts}",
        f"- Analysis status={analysis_counts}",
        "- APKs installed or executed: no",
        "- APK/DEX bytes uploaded: no",
        "- Conditions and definitions were frozen before measurement; no threshold tuning was performed.",
        "",
        "## Per-condition evaluation",
        "",
        "| Condition | FP / benign FEATURES | Benign FPR | TP / malicious FEATURES | Malicious TPR | Analysis coverage | Unresolved sample rate | Unknown reachability rate |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    if evaluation:
        for condition,rows_by_split in evaluation["per_condition_results"].items():
            m=rows_by_split["all_300"]
            u=m["unresolved"]
            lines.append(f"| {condition} | {m['FP']}/{m['benign_FEATURES_denominator']} | {m['benign_FPR']:.4f} | {m['TP']}/{m['malicious_FEATURES_denominator']} | {m['malicious_TPR']:.4f} | {m['coverage']:.4f} ({m['analysis_complete_count']}/{m['analysis_total_count']}) | {u['rate']:.4f} ({u['sample_count']}) | {u['unknown_reachability_rate']:.4f} ({u['unknown_reachability_sample_count']}) |")
        lines += ["","## Held-out validation","",json.dumps(evaluation["development_validation_split"],sort_keys=True),"","The held-out validation split was not used to tune conditions or thresholds. Overall metrics above use the full FEATURE denominators; split-specific metrics are in the JSON report.","","## UNSCANNABLE subgroup","",json.dumps(evaluation["unscannable_subgroup_summary"],sort_keys=True),"","UNSCANNABLE samples are reported separately and are never treated as structural negatives in the FEATURES FP/TP denominators."]
    lines += ["","## Telemetry schema and interpretation","",
        "Exported method telemetry uses keyed owner/method hashes, ownership categories, reachability state/reason codes, source/sink categories, and bounded resolution-confidence labels. Loader/reflection counters distinguish constructors, factories, path I/O candidates, loadClass sites, reflection lookups/invokes, resolved candidates and unresolved invocation cases.",
        "Static call-graph paths are not data-flow or payload-transfer proof. Framework callbacks, virtual dispatch, reflection, JNI/native code and runtime-loaded DEX may be incomplete.",
        "",
        "## Privacy and production boundary","",
        "The public artifact excludes APK/DEX bytes and hashes, package identifiers, raw class/method descriptors, literals, paths, URLs, signer details and user data. APKs remain ephemeral on the runner and are removed after the job.",
        "No production YARA rule, scanner verdict, hash database, ML guard, threshold, model flag or normal scan path is changed.",
    ]
    md="\n".join(lines)+"\n"
    privacy_check_markdown(md,patterns)
    args.output_markdown.write_text(md,encoding="utf-8")
    return payload

def main():
    p=argparse.ArgumentParser(description="Debug-only privacy-preserving method/call-graph DEX audit")
    for name in ("plan-json","apk-root","sample-ids-file","android-status-json","rules-source","output-json","output-markdown"): p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--source-plan-run-id",type=int,required=True); p.add_argument("--diagnostic-run-id",type=int,required=True)
    args=p.parse_args()
    try: result=audit(args)
    except Exception as exc:
        msg=str(exc); print("SAFE STOP: "+(msg if msg.isidentifier() else type(exc).__name__),file=sys.stderr); return 2
    print(f"Completed method/call-graph DEX audit: {result['selected_sample_count']} samples",flush=True); return 0
if __name__=="__main__": raise SystemExit(main())

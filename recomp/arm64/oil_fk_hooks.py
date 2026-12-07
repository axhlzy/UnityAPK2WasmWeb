"""Oil Mining's existing libfk startup behavior, scoped to its exact IL2CPP build."""
import hashlib


DIGEST = 'f0ae609251263bc88d22d3874117f1523b4d03cf651d46232a5bfbd7afb9e399'


def hooks_for(image, libraries):
    source = next((path for path in libraries if path.name == 'libil2cpp.so'), None)
    if source is None:
        raise ValueError('--oil-fk-startup requires libil2cpp.so')
    with source.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != DIGEST:
            raise ValueError('--oil-fk-startup does not match this libil2cpp.so')
    base = image.modules[source.name][0]
    awake, show, hide, set_active, interstitial, finished = (
        base + rva for rva in (0x6c1a08, 0x6c2370, 0x6c23b4, 0xb580c8, 0x5ee160, 0x5f1374)
    )
    get_class, get_method, invoke = (image.symbols[f'libil2cpp.so!{name}'] for name in (
        'il2cpp_object_get_class', 'il2cpp_class_get_method_from_name', 'il2cpp_runtime_invoke',
    ))
    # Each synthetic call sets the guest LR as BL would. Preserve the enclosing
    # guest activation and let the existing translated methods do the work.
    awake_body = f'''
    uint64_t obj = cpu->x[0];
    Original_{awake:x}(cpu, return_pc);
    if (!obj || cpu->unwind) return;
    uint64_t saved_result = cpu->x[0];
    for (unsigned offset = 0x60; offset <= 0x68; offset += 8) {{
        uint64_t panel = load8(obj + offset);
        if (!panel) continue;
        cpu->x[0] = panel;
        cpu->x[1] = cpu->x[2] = cpu->x[30] = 0;
        F_{set_active:x}(cpu, 0);
        if (cpu->unwind) return;
    }}
    cpu->x[0] = saved_result;
    cpu->x[30] = return_pc;
'''
    show_body = f'''
    uint64_t obj = cpu->x[0];
    if (!obj) return;
    cpu->x[1] = cpu->x[30] = 0;
    F_{hide:x}(cpu, 0);
    if (cpu->unwind) return;
    uint64_t callback = load8(obj + 0xb8);
    if (callback) {{
        cpu->x[0] = callback;
        cpu->x[30] = 0;
        F_{get_class:x}(cpu, 0);
        if (cpu->unwind) return;
        if (cpu->x[0]) {{
            cpu->sp -= 16;
            store8(cpu->sp, UINT64_C(0x656b6f766e49)); /* Invoke */
            store8(cpu->sp + 8, 0);
            cpu->x[1] = cpu->sp;
            cpu->x[2] = cpu->x[30] = 0;
            F_{get_method:x}(cpu, 0);
            if (cpu->unwind) return;
            if (cpu->x[0]) {{
                cpu->x[1] = callback;
                cpu->x[2] = cpu->x[30] = 0;
                cpu->x[3] = cpu->sp + 8;
                F_{invoke:x}(cpu, 0);
                if (cpu->unwind) return;
            }}
            cpu->sp += 16;
        }}
    }}
    cpu->x[30] = return_pc;
'''
    interstitial_body = f'''
    if (!cpu->x[0]) return;
    cpu->x[1] = 0;
    F_{finished:x}(cpu, return_pc);
'''
    hooks = {awake: (True, awake_body), show: (False, show_body), interstitial: (False, interstitial_body)}
    return {**hooks, **http_hooks(image, base)}, (
        hide, set_active, finished, get_class, get_method, invoke,
        0x2273d64, image.symbols['libil2cpp.so!il2cpp_string_new_utf16'],
    )


HTTP_IMPORTS = {
    f'{0x7ffa000000001000 + i:x}': f'oil_http_{name}'
    for i, name in enumerate(('track', 'send', 'result', 'status', 'error', 'text', 'forget', 'release'))
}


def http_hooks(image, base):
    get, send, result, status, error, text, dispose, download = (
        base + rva for rva in (0x1104b44, 0x1103e38, 0x1104364, 0x11043a4,
                              0x11041bc, 0x1102fbc, 0x11035f8, 0x1103d64)
    )
    string = image.symbols['libil2cpp.so!il2cpp_string_new_utf16']
    tokens = {name.removeprefix('oil_http_'): f'UINT64_C(0x{addr})' for addr, name in HTTP_IMPORTS.items()}

    def dispatch(name):
        return f'cpu->x[30] = 0; dispatch(cpu, {tokens[name]}, 0); if (cpu->unwind) return;'

    def observe(fn, name):
        return f'''
        uint64_t obj = cpu->x[0], method = cpu->x[1];
        {dispatch(name)}
        cpu->x[0] = obj; cpu->x[1] = method; cpu->x[30] = return_pc;
        Original_{fn:x}(cpu, return_pc);
        '''

    def override(fn, name, is_string):
        conversion = f'''
        if (cpu->x[0]) {{
            uint64_t addr = cpu->x[0];
            cpu->x[0] = addr + 4; cpu->x[1] = load4(addr); cpu->x[30] = 0;
            F_{string:x}(cpu, 0);
            uint64_t value = cpu->x[0];
            cpu->x[0] = addr;
            {dispatch('release')}
            cpu->x[0] = value;
        }}
        ''' if is_string else ''
        return f'''
        uint64_t obj = cpu->x[0], method = cpu->x[1];
        {dispatch(name)}
        if (cpu->x[0] == UINT64_MAX) {{
            cpu->x[0] = obj; cpu->x[1] = method; cpu->x[30] = return_pc;
            Original_{fn:x}(cpu, return_pc);
            return;
        }}
        {conversion}
        cpu->x[30] = return_pc;
        '''

    track = f'''
    uint64_t uri = cpu->x[0];
    Original_{get:x}(cpu, return_pc);
    if (cpu->unwind || !cpu->x[0]) return;
    uint64_t obj = cpu->x[0];
    cpu->x[1] = cpu->x[30] = 0;
    F_{download:x}(cpu, 0);
    if (cpu->unwind) return;
    cpu->x[2] = cpu->x[0]; cpu->x[0] = obj; cpu->x[1] = uri;
    {dispatch('track')}
    cpu->x[0] = obj; cpu->x[30] = return_pc;
    '''
    return {
        get: (True, track),
        send: (True, observe(send, 'send')),
        dispose: (True, observe(dispose, 'forget')),
        result: (True, override(result, 'result', False)),
        status: (True, override(status, 'status', False)),
        error: (True, override(error, 'error', True)),
        text: (True, override(text, 'text', True)),
    }

require 'set'
require 'rbbcc/consts'
require 'rbbcc/table'
require 'rbbcc/symbol_cache'
require 'rbbcc/debug'

module RbBCC
  SYSCALL_PREFIXES = [
    "sys_",
    "__x64_sys_",
    "__x32_compat_sys_",
    "__ia32_compat_sys_",
    "__arm64_sys_",
    "__s390x_sys_",
    "__s390_sys_",
    "__riscv_sys_",
  ]
  DEBUGFS = "/sys/kernel/debug"
  TRACEFS = File.exist?("#{DEBUGFS}/tracing") ? "#{DEBUGFS}/tracing" : "/sys/kernel/tracing"

  class BCC
    class << self
      def _find_file(filename)
        if filename
          unless File.exist?(filename)
            t = File.expand_path "../#{filename}", $0
            if File.exist?(t)
              filename = t
            else
              raise "Could not find file #{filename}"
            end
          end
        end
        return filename
      end

      def ksym(addr, show_module: false, show_offset: false)
        self.sym(addr, -1, show_module: show_module, show_offset: show_offset, demangle: false)
      end

      def ksymname(name)
        SymbolCache.resolve_global(name)
      end

      def support_raw_tracepoint
        # kernel symbol "bpf_find_raw_tracepoint"
        # indicates raw_tracepint support
        ksymname("bpf_find_raw_tracepoint") || ksymname("bpf_get_raw_tracepoint")
      end

      def get_kprobe_functions(event_re)
        blacklist = kprobe_symbols("#{DEBUGFS}/kprobes/blacklist", 1)
        available = kprobe_symbols("#{TRACEFS}/available_filter_functions", 0)
        pattern = /\A(?:#{event_re})\z/
        fns = Set.new
        init = irq = :before
        File.open("/proc/kallsyms", "rb") do |avail_file|
          avail_file.each_line do |line|
            t, fn = line.split[1, 2]
            case fn
            when '__init_begin'
              init = :inside if init == :before
              next
            when '__init_end'
              init = :after if init == :inside
              next
            when '__irqentry_text_start'
              irq = :inside if irq == :before
              next
            when '__irqentry_text_end'
              # An empty IRQ section can have its end listed before its start.
              irq = :after
              next
            end
            next if init == :inside || irq == :inside
            next unless fn && %w[t T w W].include?(t)
            next if fn.start_with?('_kbl_addr_', '__perf', 'perf_', '__SCT__')
            next if /\.cold(?:\.\d+)?\z/.match?(fn)
            next unless pattern.match?(fn) && available.include?(fn) && !blacklist.include?(fn)

            fns << fn
          end
        end
        fns.to_a unless fns.empty?
      end

      def kprobe_symbols(path, column)
        File.open(path, "rb") do |file|
          file.each_line.to_set { |line| line.split[column] }
        end
      rescue Errno::EPERM
        Set.new
      end
      private :kprobe_symbols

      def check_path_symbol(module_, symname, addr, pid)
        sym = Clib::BCCSymbol.malloc
        c_pid = pid == -1 ? 0 : pid
        if Clib.bcc_resolve_symname(module_, symname, (addr || 0x0), c_pid, nil, sym) < 0
          raise("could not determine address of symbol %s" % symname)
        end
        module_path = Clib.__extract_char sym.module
        # XXX: need to free char* in ruby ffi?
        Clib.bcc_procutils_free(sym.module)
        return module_path, sym.offset
      end

      def decode_table_type(desc)
        return desc if desc.is_a?(String)
        anon = []
        fields = []
        # e.g. ["bpf_stacktrace", [["ip", "unsigned long long", [127]]], "struct_packed"]
        name, typedefs, data_type = desc
        typedefs.each do |field|
          case field.size
          when 2
            fields << "#{decode_table_type(field[1])} #{field[0]}"
          when 3
            ftype = field.last
            if ftype.is_a?(Array)
              fields << "#{decode_table_type(field[1])}[#{ftype[0]}] #{field[0]}"
            elsif ftype.is_a?(Integer)
              warn("Warning: Ruby fiddle does not support bitfield member, ignoring")
              warn("Adding member `#{field[1]} #{field[0]}:#{ftype}'")
              fields << "#{decode_table_type(field[1])} #{field[0]}"
            elsif %w(union struct struct_packed).in?(ftype)
              name = field[0]
              if name.empty?
                name = "__anon%d" % anon.size
                anon << name
              end
              # FIXME: nested struct
              fields << "#{decode_table_type(field)} #{name}"
            else
              raise("Failed to decode type #{field.inspect}")
            end
          else
            raise("Failed to decode type #{field.inspect}")
          end
        end
        c = nil
        if data_type == "union"
          c = Fiddle::Importer.union(fields)
        else
          c = Fiddle::Importer.struct(fields)
        end

        fields.each do |field|
          md = /^char\[(\d+)\] ([_a-zA-Z0-9]+)/.match(field)
          if md
            c.alias_method "__super_#{md[2]}", md[2]
            c.define_method md[2] do
              # Split the char[] in the place where the first \0 appears
              raw = __send__("__super_#{md[2]}")
              raw = raw[0...raw.index(0)] if raw.index(0)
              raw.pack("c*")
            end
          end
        end

        c.define_singleton_method :original_desc do
          desc
        end
        c.define_singleton_method :fields do
          fields
        end
        orig_name = c.inspect
        c.define_singleton_method :inspect do
          orig_name.sub(/(?=>$)/, " original_desc=#{desc.inspect}") rescue super
        end
        c
      end

      def sym(addr, pid, show_module: false, show_offset: false, demangle: true)
        # FIXME: case of typeofaddr.find('bpf_stack_build_id')
        #s = Clib::BCCSymbol.malloc
        #b = Clib::BCCStacktraceBuildID.malloc
        #b.status = addr.status
        #b.build_id = addr.build_id
        #b.u = addr.offset
        #Clib.bcc_buildsymcache_resolve(BPF.bsymcache, b, s)

        name, offset_, module_ = SymbolCache.cache(pid).resolve(addr, demangle)
        offset = (show_offset && name) ? ("+0x%x" % offset_) : ""
        name = name || "[unknown]"
        name = name + offset
        module_ = (show_module && module_) ? " [#{File.basename.basename(module_)}]" : ""
        return name + module_
      end

      def attach_raw_socket(fn, dev)
        unless fn.is_a?(Hash)
          raise "arg 1 must be of BPF.Function Hash"
        end
        sock = Clib.bpf_open_raw_sock(dev)
        if sock < 0
          raise SystemCallError.new("Failed to open raw device %s" % dev, Fiddle.last_error)
        end

        res = Clib.bpf_attach_socket(sock, fn[:fd])
        if res < 0
          raise SystemCallError.new("Failed to attach BPF to device %s" % dev, Fiddle.last_error)
        end
        fn[:sock] = sock
        fn
      end

      #: (Integer | Hash[Symbol, untyped] fd, String path) -> String
      def pin!(fd, path)
        fd = fd[:fd] if fd.is_a?(Hash)
        unless fd.is_a?(Integer) && fd >= 0
          raise ArgumentError, "fd must exist and be a non-negative Integer"
        end
        unless path.is_a?(String) && !path.empty?
          raise ArgumentError, "path must be a non-empty String"
        end

        res = Clib.bpf_obj_pin(fd, path)
        if res < 0
          raise SystemCallError.new("Failed to pin BPF object to %s" % path, Fiddle.last_error)
        end
        path
      end
    end

    def initialize(text: "", src_file: nil, hdr_file: nil, debug: 0, cflags: [], usdt_contexts: [], allow_rlimit: 0, dev_name: nil)
      @kprobe_fds = {}
      @uprobe_fds = {}
      @tracepoint_fds = {}
      @raw_tracepoint_fds = {}
      @kfunc_fds = {}
      @lsm_fds = {}

      if src_file
        src_file = BCC._find_file(src_file)
        hdr_file = BCC._find_file(hdr_file)
      end

      if src_file
        text = File.read(src_file)
      end

      @usdt_contexts = usdt_contexts
      if code = gen_args_from_usdt
        text = code + text
      end


      cflags_safe = if cflags.empty? or !cflags[-1].nil?
                      cflags + [nil]
                    else
                      cflags
                    end

      @module = Clib.do_bpf_module_create_c_from_string(
        text,
        debug,
        cflags_safe.pack("p*"),
        cflags_safe.size,
        allow_rlimit,
        dev_name
      )

      @funcs = {}
      @tables = {}
      @perf_buffers = {}
      @_ringbuf_manager = nil

      if !@module || @module.null?
        raise "BPF module not created"
      end

      begin
        trace_autoload!

        @usdt_contexts.each do |usdt|
          usdt.enumerate_active_probes.each do |probe|
            attach_uprobe(name: probe.binpath, fn_name: probe.fn_name, addr: probe.addr, pid: probe.pid)
          end
        end
      rescue StandardError
        cleanup
        raise
      end

      at_exit { self.cleanup }
    end
    attr_reader :module, :perf_buffers

    def gen_args_from_usdt
      ptr = Clib.bcc_usdt_genargs(@usdt_contexts.map(&:context).pack('J*'), @usdt_contexts.size)
      if !ptr || ptr.null?
        return nil
      end

      Clib.__extract_char ptr
    end

    def load_func(func_name, prog_type, device: nil)
      return @funcs[func_name] if @funcs.key?(func_name)

      validate_kfunc_name!(func_name) if func_name.start_with?("kfunc__", "kretfunc__")
      start = Clib.bpf_function_start(@module, func_name)
      raise "Unknown program #{func_name}" if !start || start.null?

      log_level = 0
      fd = Clib.do_bcc_func_load(@module, prog_type, func_name,
             start,
             Clib.bpf_function_size(@module, func_name),
             Clib.bpf_module_license(@module),
             Clib.bpf_module_kern_version(@module),
             log_level, nil, 0, device)
      if fd < 0
        raise SystemCallError.new("Failed to load BPF program #{func_name}", Fiddle.last_error)
      end
      fnobj = {fd: fd, name: func_name}
      @funcs[func_name] = fnobj
      return fnobj
    end

    def attach_tracepoint(tp: "", tp_re: "", fn_name: "")
      parts = tp.split(':', -1)
      raise ArgumentError, "Invalid tracepoint #{tp}" unless parts.size == 2 && parts.none?(&:empty?)
      tp_category, tp_name = parts
      fn = load_func(fn_name, BPF::TRACEPOINT)
      fd = Clib.bpf_attach_tracepoint(fn[:fd], tp_category, tp_name)
      if fd < 0
        raise SystemCallError.new("Failed to attach BPF program #{fn_name} to tracepoint #{tp}", Fiddle.last_error)
      end
      Util.debug "Attach: #{tp}"
      @tracepoint_fds[tp] = fd
      self
    end

    def attach_raw_tracepoint(tp: "", fn_name: "")
      if @raw_tracepoint_fds.keys.include?(tp)
        raise "Raw tracepoint #{tp} has been attached"
      end

      fn = load_func(fn_name, BPF::RAW_TRACEPOINT)
      fd = Clib.bpf_attach_raw_tracepoint(fn[:fd], tp)
      if fd < 0
        raise SystemCallError.new("Failed to attach BPF program #{fn_name} to raw tracepoint #{tp}", Fiddle.last_error)
      end
      Util.debug "Attach: #{tp}"
      @raw_tracepoint_fds[tp] = fd
      self
    end

    def attach_kprobe(event:, fn_name:, event_off: 0)
      fn = load_func(fn_name, BPF::KPROBE)
      ev_name = "p_" + event.gsub(/[\+\.]/, "_")
      fd = Clib.bpf_attach_kprobe(fn[:fd], 0, ev_name, event, event_off, 0)
      if fd < 0
        raise SystemCallError.new("Failed to attach BPF program #{fn_name} to kprobe #{event}", Fiddle.last_error)
      end
      Util.debug "Attach: #{ev_name}"
      @kprobe_fds[ev_name] = fd
      [ev_name, fd]
    end

    def attach_kretprobe(event:, fn_name:, event_re: nil, maxactive: 0)
      # TODO: if event_re ...
      fn = load_func(fn_name, BPF::KPROBE)
      ev_name = "r_" + event.gsub(/[\+\.]/, "_")
      fd = Clib.bpf_attach_kprobe(fn[:fd], 1, ev_name, event, 0, maxactive)
      if fd < 0
        raise SystemCallError.new("Failed to attach BPF program #{fn_name} to kretprobe #{event}", Fiddle.last_error)
      end
      Util.debug "Attach: #{ev_name}"
      @kprobe_fds[ev_name] = fd
      [ev_name, fd]
    end

    def attach_uprobe(name: "", sym: "", addr: nil, fn_name: "", pid: -1)
      path, addr = BCC.check_path_symbol(name, sym, addr, pid)

      fn = load_func(fn_name, BPF::KPROBE)
      ev_name = to_uprobe_evname("p", path, addr, pid)
      fd = Clib.bpf_attach_uprobe(fn[:fd], 0, ev_name, path, addr, pid)
      if fd < 0
        raise SystemCallError.new(Fiddle.last_error)
      end
      Util.debug "Attach: #{ev_name}"

      @uprobe_fds[ev_name] = fd
      [ev_name, fd]
    end

    def attach_uretprobe(name: "", sym: "", addr: nil, fn_name: "", pid: -1)
      path, addr = BCC.check_path_symbol(name, sym, addr, pid)

      fn = load_func(fn_name, BPF::KPROBE)
      ev_name = to_uprobe_evname("r", path, addr, pid)
      fd = Clib.bpf_attach_uprobe(fn[:fd], 1, ev_name, path, addr, pid)
      if fd < 0
        raise SystemCallError.new(Fiddle.last_error)
      end
      Util.debug "Attach: #{ev_name}"

      @uprobe_fds[ev_name] = fd
      [ev_name, fd]
    end

    def detach_tracepoint(tp)
      unless @tracepoint_fds.keys.include?(tp)
        raise "Tracepoint #{tp} is not attached"
      end
      res = Clib.bpf_close_perf_event_fd(@tracepoint_fds[tp])
      if res < 0
        raise "Failed to detach BPF from tracepoint"
      end
      tp_category, tp_name = tp.split(':')
      res = Clib.bpf_detach_tracepoint(tp_category, tp_name)
      if res < 0
        raise "Failed to detach BPF from tracepoint"
      end
      @tracepoint_fds.delete(tp)
    end

    def detach_raw_tracepoint(tp)
      unless @raw_tracepoint_fds.keys.include?(tp)
        raise "Raw tracepoint #{tp} is not attached"
      end
      begin
        File.for_fd(@raw_tracepoint_fds[tp]).close
      rescue => e
        warn "Closing fd failed: #{e.inspect}. Ignore and skip"
      end
      @raw_tracepoint_fds.delete(tp)
    end

    def attach_kfunc(fn_name:)
      attach_kernel_func("kfunc__", fn_name)
    end

    def attach_kretfunc(fn_name:)
      attach_kernel_func("kretfunc__", fn_name)
    end

    def detach_kfunc(fn_name)
      detach_kernel_func("kfunc__", fn_name)
    end

    def detach_kretfunc(fn_name)
      detach_kernel_func("kretfunc__", fn_name)
    end

    def attach_lsm(fn_name: "")
      if @lsm_fds.keys.include?(fn_name)
        raise "LSM #{fn_name} has been attached"
      end

      fn = load_func(fn_name, BPF::LSM)
      fd = Clib.bpf_attach_lsm(fn[:fd])
      if fd < 0
        raise SystemCallError.new("Failed to attach LSM #{fn_name}", Fiddle.last_error)
      end
      Util.debug "Attach: #{fn_name}"
      @lsm_fds[fn_name] = fd
      self
    end

    def detach_lsm(fn_name)
      unless @lsm_fds.keys.include?(fn_name)
        raise "LSM #{fn_name} is not attached"
      end

      begin
        File.for_fd(@lsm_fds[fn_name]).close
      rescue => e
        warn "Closing fd failed: #{e.inspect}. Ignore and skip"
      end
      @lsm_fds.delete(fn_name)
    end

    def detach_kprobe_event(ev_name)
      unless @kprobe_fds.keys.include?(ev_name)
        raise "Event #{ev_name} not registered"
      end
      if Clib.bpf_close_perf_event_fd(@kprobe_fds[ev_name]) < 0
        raise SystemCallError.new(Fiddle.last_error)
      end
      if Clib.bpf_detach_kprobe(ev_name) < 0
        raise SystemCallError.new(Fiddle.last_error)
      end
      @kprobe_fds.delete(ev_name)
    end

    def detach_uprobe_event(ev_name)
      unless @uprobe_fds.keys.include?(ev_name)
        raise "Event #{ev_name} not registered"
      end
      if Clib.bpf_close_perf_event_fd(@uprobe_fds[ev_name]) < 0
        raise SystemCallError.new(Fiddle.last_error)
      end
      if Clib.bpf_detach_uprobe(ev_name) < 0
        raise SystemCallError.new(Fiddle.last_error)
      end
      @uprobe_fds.delete(ev_name)
    end

    def num_open_kprobes
      @kprobe_fds.size
    end

    def num_open_uprobes
      @uprobe_fds.size
    end

    def num_open_tracepoints
      @tracepoint_fds.size
    end

    def num_open_lsms
      @lsm_fds.size
    end

    def tracefile
      @tracefile ||= File.open("#{TRACEFS}/trace_pipe", "rb")
    end

    def trace_readline
      tracefile.readline(1024)
    end

    def trace_print(fmt: nil)
      loop do
        if fmt
        # TBD
        else
          line = trace_readline
        end
        puts line
        $stdout.flush
      end
    end

    def trace_fields(&do_each_line)
      ret = []
      while buf = trace_readline
        next if buf.chomp.empty?
        next if buf.start_with? "CPU:"
        task = buf[0..15].lstrip()
        meta, _addr, msg = buf[17..-1].split(": ", 3)
        pid, cpu, flags, ts = meta.split(" ")
        cpu = cpu[1..-2]

        if do_each_line
          do_each_line.call(task, pid, cpu, flags, ts, msg)
        else
          ret = [task, pid, cpu, flags, ts, msg]
          break
        end
      end
      ret
    end

    def cleanup
      @kprobe_fds.each do |k, v|
        detach_kprobe_event(k)
      end

      @uprobe_fds.each do |k, v|
        detach_uprobe_event(k)
      end

      @tracepoint_fds.each do |k, v|
        detach_tracepoint(k)
      end

      @raw_tracepoint_fds.each do |k, v|
        detach_raw_tracepoint(k)
      end

      @kfunc_fds.each_value { |fd| IO.for_fd(fd).close }
      @kfunc_fds.clear

      @lsm_fds.each do |k, v|
        detach_lsm(k)
      end

      @funcs.each_value { |fn| IO.for_fd(fn[:fd]).close }
      @funcs.clear
      if @module
        Clib.bpf_module_destroy(@module)
        @module = nil
      end
    end

    attr_reader :tables
    def get_table(name, keytype: nil, leaftype: nil, reducer: nil)
      map_id = Clib.bpf_table_id(@module, name)
      map_fd = Clib.bpf_table_fd(@module, name)

      raise KeyError, "map not found" if map_fd < 0
      unless keytype
        key_desc = Clib.bpf_table_key_desc(@module, name)
        raise("Failed to load BPF Table #{name} key desc") if key_desc.null?
        keytype = BCC.decode_table_type(eval(key_desc.to_extracted_char_ptr))
      end

      unless leaftype
        leaf_desc = Clib.bpf_table_leaf_desc(@module, name)
        raise("Failed to load BPF Table #{name} leaf desc") if leaf_desc.null?

        leaftype = BCC.decode_table_type(eval(leaf_desc.to_extracted_char_ptr))
      end
      return Table.new(self, map_id, map_fd, keytype, leaftype, name, reducer: reducer)
    end

    def [](key)
      self.tables[key] ||= get_table(key)
    end

    def []=(key, value)
      self.tables[key] = value
    end

    def perf_buffer_poll(timeout=-1)
      readers = self.perf_buffers.values
      readers.each {|r| r.size = Clib::PerfReader.size }
      pack = readers.map{|r| r[0, Clib::PerfReader.size] }.pack('p*')
      Clib.perf_reader_poll(readers.size, pack, timeout)
    end

    def _open_ring_buffer(map_fd, fn, ctx)
      # Avoid GC'ing function pointer
      @_ring_buffer_fns ||= [] 
      @_ring_buffer_fns << fn
      buf = Clib.bpf_new_ringbuf(map_fd, @_ring_buffer_fns[-1], ctx)
      if !buf
        raise "Could not open ring buffer"
      end
      @_ringbuf_manager ||= buf
    end
    
    def ring_buffer_poll(timeout=-1)
      unless @_ringbuf_manager
        raise "No ring buffers to poll"
      end
      Clib.bpf_poll_ringbuf(@_ringbuf_manager, timeout)
    end
    
    def ksymname(name)
      SymbolCache.resolve_global(name)
    end

    def get_syscall_prefix
      SYSCALL_PREFIXES.each do |prefix|
        if ksymname("%sbpf" % prefix)
          return prefix
        end
      end
      SYSCALL_PREFIXES[0]
    end

    def get_syscall_fnname(name)
      get_syscall_prefix + name
    end

    private
    def trace_autoload!
      Clib.bpf_num_functions(@module).times do |i|
        ptr = Clib.bpf_function_name(@module, i)
        next if !ptr || ptr.null?

        func_name = ptr.to_s
        Util.debug "Found fnc: #{func_name}"
        prefix, separator, target = func_name.partition("__")
        next if separator.empty?

        case prefix
        when "kprobe"
          attach_kprobe(event: fix_syscall_fnname(target), fn_name: func_name)
        when "kretprobe"
          attach_kretprobe(event: fix_syscall_fnname(target), fn_name: func_name)
        when "tracepoint"
          attach_tracepoint(tp: target.gsub("__", ":"), fn_name: func_name)
        when "raw_tracepoint"
          attach_raw_tracepoint(tp: target, fn_name: func_name)
        when "kfunc"
          attach_kfunc(fn_name: func_name)
        when "kretfunc"
          attach_kretfunc(fn_name: func_name)
        when "lsm"
          attach_lsm(fn_name: func_name)
        end
      end
    end

    def fix_syscall_fnname(name)
      prefix = SYSCALL_PREFIXES.find { |candidate| name.start_with?(candidate) }
      prefix ? get_syscall_fnname(name.delete_prefix(prefix)) : name
    end

    def validate_kfunc_name!(name)
      return unless Clib.libbcc_version_gteq?("0.28.0")

      # libbcc splits at the second "__" and copies the module into char[64].
      _, mod, target = name.split("__", 3)
      unless mod.bytesize.between?(1, 63) && target && !target.empty? && !name.include?("\0")
        raise ArgumentError, "Expected <kfunc|kretfunc>__<module>__<function>, got #{name.inspect}"
      end
    end

    def attach_kernel_func(prefix, fn_name)
      fn_name = prefix + fn_name unless fn_name.start_with?(prefix)
      raise "#{fn_name} has been attached" if @kfunc_fds.key?(fn_name)

      fn = load_func(fn_name, BPF::TRACING)
      fd = Clib.bpf_attach_kfunc(fn[:fd])
      if fd < 0
        raise SystemCallError.new("Failed to attach #{fn_name}", Fiddle.last_error)
      end
      Util.debug "Attach: #{fn_name}"
      @kfunc_fds[fn_name] = fd
      self
    end

    def detach_kernel_func(prefix, fn_name)
      fn_name = prefix + fn_name unless fn_name.start_with?(prefix)
      raise "#{fn_name} is not attached" unless @kfunc_fds.key?(fn_name)

      IO.for_fd(@kfunc_fds[fn_name]).close
      @kfunc_fds.delete(fn_name)
    end

    def to_uprobe_evname(prefix, path, addr, pid)
      if pid == -1
        return "%s_%s_0x%x" % [prefix, path.gsub(/[^_a-zA-Z0-9]/, "_"), addr]
      else
        return "%s_%s_0x%x_%d" % [prefix, path.gsub(/[^_a-zA-Z0-9]/, "_"), addr, pid]
      end
    end
  end
end

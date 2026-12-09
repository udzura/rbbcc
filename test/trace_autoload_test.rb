require 'minitest/autorun'
require 'rbbcc'

class TraceAutoloadTest < Minitest::Test
  include RbBCC

  def test_dispatches_only_known_prefixes_within_the_function_count
    names = %w[
      kprobe__sys_clone kretprobe____s390_sys_read kprobe__vfs_read
      tracepoint__sched__sched_switch raw_tracepoint__sys_enter
      kfunc__vmlinux__vfs_read kretfunc__my_module__my_fn lsm__file_open
      kprobe helper__kprobe__foo kmod_ret__foo
    ]
    names << nil
    bcc = BCC.allocate
    calls = []
    %i[kprobe kretprobe tracepoint raw_tracepoint kfunc kretfunc lsm].each do |kind|
      bcc.define_singleton_method("attach_#{kind}") { |**args| calls << [kind, args] }
    end
    bcc.define_singleton_method(:ksymname) { |name| name == "__riscv_sys_bpf" }
    lookup = lambda do |_, index|
      name = names.fetch(index)
      name ? Fiddle::Pointer[name] : Fiddle::NULL
    end
    Clib.stub(:bpf_num_functions, names.size) do
      Clib.stub(:bpf_function_name, lookup) { bcc.send(:trace_autoload!) }
    end

    assert_equal [
      [:kprobe, { event: "__riscv_sys_clone", fn_name: names[0] }],
      [:kretprobe, { event: "__riscv_sys_read", fn_name: names[1] }],
      [:kprobe, { event: "vfs_read", fn_name: names[2] }],
      [:tracepoint, { tp: "sched:sched_switch", fn_name: names[3] }],
      [:raw_tracepoint, { tp: "sys_enter", fn_name: names[4] }],
      [:kfunc, { fn_name: names[5] }],
      [:kretfunc, { fn_name: names[6] }],
      [:lsm, { fn_name: names[7] }],
    ], calls
  end

  def test_syscall_prefix_detection_and_fallback
    bcc = BCC.allocate
    %w[__s390x_sys_ __s390_sys_ __riscv_sys_].each do |prefix|
      bcc.stub(:ksymname, ->(name) { name == "#{prefix}bpf" }) do
        assert_equal "#{prefix}read", bcc.send(:fix_syscall_fnname, "__x64_sys_read")
      end
    end
    bcc.stub(:ksymname, false) do
      assert_equal "sys_read", bcc.send(:fix_syscall_fnname, "__s390x_sys_read")
    end
  end

  def test_kfunc_entry_and_exit_use_separate_links
    programs = {}
    links = {}
    load = lambda do |_, type, name, *args|
      assert_equal BPF::TRACING, type
      assert_equal(-1, args.last)
      programs[name] = IO.sysopen(File::NULL)
    end
    attach = ->(fd) { links[fd] = IO.sysopen(File::NULL) }
    Clib.stub(:bcc_func_load, load) do
      Clib.stub(:bpf_attach_kfunc, attach) do
        bcc = BCC.new(text: <<~C)
          KFUNC_PROBE(vfs_read) { return 0; }
          KRETFUNC_PROBE(vfs_read) { return 0; }
        C
        entry = links.fetch(programs.fetch("kfunc__vmlinux__vfs_read"))
        exit_link = links.fetch(programs.fetch("kretfunc__vmlinux__vfs_read"))
        assert_raises(RuntimeError) { bcc.attach_kfunc(fn_name: "vmlinux__vfs_read") }
        assert_raises(RuntimeError) { bcc.attach_kretfunc(fn_name: "kretfunc__vmlinux__vfs_read") }
        bcc.detach_kfunc("vmlinux__vfs_read")
        assert_closed(entry)
        assert_raises(RuntimeError) { bcc.detach_kfunc("kfunc__vmlinux__vfs_read") }
        bcc.detach_kretfunc("kretfunc__vmlinux__vfs_read")
        assert_closed(exit_link)
        bcc.cleanup
        programs.each_value { |fd| assert_closed(fd) }
      end
    end
  end

  def test_failed_autoload_closes_previous_links_and_programs
    programs = []
    link = nil
    load = lambda do |*|
      fd = IO.sysopen(File::NULL)
      programs << fd
      fd
    end
    attach = lambda do |_|
      next -1 if link
      link = IO.sysopen(File::NULL)
    end
    Clib.stub(:bcc_func_load, load) do
      Clib.stub(:bpf_attach_kfunc, attach) do
        assert_raises(SystemCallError) do
          BCC.new(text: <<~C)
            KFUNC_PROBE(vfs_read) { return 0; }
            MODULE_KRETFUNC_PROBE(my_module, my_fn) { return 0; }
          C
        end
      end
    end
    assert_equal 2, programs.size
    assert_closed(link)
    programs.each { |fd| assert_closed(fd) }
  end

  def test_invalid_names_are_rejected_before_native_load
    bcc = BCC.allocate
    bcc.instance_variable_set(:@funcs, {})
    Clib.stub(:bpf_function_start, Fiddle::NULL) do
      ["kfunc__foo", "kretfunc____foo", "kfunc__vmlinux__", "kfunc__#{'m' * 64}__foo"].each do |name|
        assert_raises(ArgumentError) { bcc.load_func(name, BPF::TRACING) }
      end
      assert_raises(ArgumentError) { bcc.attach_tracepoint(tp: "sched") }
      assert_raises(ArgumentError) { bcc.attach_tracepoint(tp: "sched:switch:extra") }
      err = assert_raises(RuntimeError) { bcc.load_func("missing", BPF::KPROBE) }
      assert_match(/Unknown program missing/, err.message)
    end
  end

  private

  def assert_closed(fd)
    assert_raises(Errno::EBADF) { IO.for_fd(fd, autoclose: false) }
  end
end

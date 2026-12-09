require 'minitest/autorun'
require 'rbbcc'

class TraceAutoloadTest < Minitest::Test
  include RbBCC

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
end

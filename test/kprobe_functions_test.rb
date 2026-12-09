require 'minitest/autorun'
require 'stringio'
require 'rbbcc'

class KprobeFunctionsTest < Minitest::Test
  include RbBCC

  def test_skips_init_and_irq_sections_and_resumes_after_each
    names = %w[before __init_begin init_fn __init_end middle
               __irqentry_text_start irq_fn __irqentry_text_end after]
    assert_equal %w[before middle after], functions(names)
  end

  def test_empty_irq_section_can_end_before_it_starts
    names = %w[__irqentry_text_end __irqentry_text_start after]
    assert_equal %w[after], functions(names)
  end

  def test_filters_non_traceable_symbols_and_duplicates
    names = %w[ok ok weak data blocked unavailable _kbl_addr_foo __perf_event perf_event
               __SCT__foo foo.cold foo.cold.12 foo.cold_suffix]
    assert_equal %w[ok weak foo.cold_suffix], functions(names, available: names - ["unavailable"])
  end

  def test_requires_a_full_match_and_preserves_nil_for_no_matches
    names = %w[read readv pread write writev]
    assert_equal %w[read write], functions(names, pattern: "read|write")
    assert_equal %w[read readv], functions(names, pattern: /READ.*/i)
    assert_nil functions(names, pattern: "ead")
  end

  def test_eperm_on_a_filter_file_is_treated_as_an_empty_set
    assert_equal %w[blocked], functions(%w[blocked], blacklist: Errno::EPERM)
    assert_nil functions(%w[ok], available: Errno::EPERM)
    assert_raises(Errno::ENOENT) { functions(%w[ok], available: Errno::ENOENT) }
  end

  private

  def functions(names, pattern: ".*", available: names, blacklist: "0x0-0x1 blocked\n")
    types = { "data" => "D", "weak" => "w" }
    files = {
      "#{DEBUGFS}/kprobes/blacklist" => blacklist,
      "#{TRACEFS}/available_filter_functions" => available.is_a?(Array) ?
        available.map { |fn| "#{fn} [module]\n" }.join : available,
      "/proc/kallsyms" => names.map { |fn| "0000 #{types.fetch(fn, 'T')} #{fn}\n" }.join,
    }
    open_file = lambda do |path, mode, &block|
      content = files.fetch(path)
      raise content if content.is_a?(Class)
      StringIO.open(content, mode, &block)
    end
    File.stub(:open, open_file) { BCC.get_kprobe_functions(pattern) }
  end
end

<?php

class UtilityHelpersTest extends PHPUnit_Framework_TestCase
{
    public function testArrayTrimRemovesWhitespaceAndEmptyValues()
    {
        $this->assertSame(array('one', 'two'), array_trim(array(' one ', '', 'two', '   ')));
    }

    public function testDivSubReturnsQuotientAndRemainder()
    {
        $this->assertSame(array(3, 2), div_sub(11, 3));
        $this->assertSame(array(0, 0), div_sub(11, 0));
    }

    public function testTimeHelpersConvertValues()
    {
        $this->assertSame(3720, hm_to_sec('01:02'));
        $this->assertSame('01:02', sec_to_hm(3720));
    }

    public function testEncryptionLabelsAreMapped()
    {
        $this->assertSame('Open (risky)', encrypt_map('None', 'AES'));
        $this->assertSame('WPA2-PSK (TKIP/AES)', encrypt_map('WPA2-Personal', 'AES+TKIP'));
    }

    public function testIpv6ResolverUsesTheFirstAvailableValue()
    {
        $this->assertSame('2001:db8::1', resolve_IPV6_global_address('2001:db8::1', '2001:db8::2'));
        $this->assertSame('2001:db8::2', resolve_IPV6_global_address('', '2001:db8::2'));
        $this->assertSame('', resolve_IPV6_global_address(null, null));
    }
}

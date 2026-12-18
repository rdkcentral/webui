<?php

function getStr($parameter)
{
    if ($parameter === 'Device.Time.UTC_Enable') {
        return 'false';
    }

    if ($parameter === 'Device.Time.TimeOffset') {
        return '0';
    }

    return '';
}

require_once __DIR__ . '/../../source/Styles/xb3/code/includes/utility.php';
